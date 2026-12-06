"""tc wrapper (TBF for a simple cap, HTB for traffic classes). Remembers what WE created in state/tc_state.json
so we never delete a qdisc that belongs to someone else.

The saved file only records intent. The kernel is the source of truth: a qdisc lives in the network namespace and disappears when
a container restarts, while the file (on a bind mount) survives. Every report and every apply therefore reads the qdisc back."""
from __future__ import annotations

import json
import re
from pathlib import Path

from core.backend import Backend, BackendError
from .models import BandwidthLimit

FOREIGN_OK = {"noqueue", "pfifo_fast", "fq_codel", "mq", "noop", "pfifo", "fq"}  # default qdiscs we may replace
RATE_TOLERANCE = 0.01   # tc rounds rates slightly when printing them
_UNITS = {"bit": 1e-6, "kbit": 1e-3, "mbit": 1.0, "gbit": 1e3, "tbit": 1e6}


def _fmt(mbit: float) -> str:
    return f"{mbit:g}mbit"


def parse_tc_rate(token: str | None) -> float | None:
    """'20Mbit' -> 20.0 ; '500Kbit' -> 0.5 ; anything else -> None."""
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(bit|kbit|mbit|gbit|tbit)", (token or "").lower())
    return float(m.group(1)) * _UNITS[m.group(2)] if m else None


class TcWrapper:
    def __init__(self, backend: Backend, state_file: Path):
        self.b = backend
        self.state_file = Path(state_file)
        self.state_file.parent.mkdir(parents=True, exist_ok=True)

    # -- ownership state
    def state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def save_state(self, st: dict) -> None:
        self.state_file.write_text(json.dumps(st, indent=2))

    # -- low level
    def _tc(self, *args, check=True):
        r = self.b.run("tc", list(args))
        if check and r.rc != 0:
            raise BackendError(f"tc {' '.join(args)} failed: {r.stderr.strip()}")
        return r

    def root_kind(self, iface: str) -> str:
        return self.kernel(iface)["kind"]

    def kernel(self, iface: str) -> dict:
        """What the kernel actually has on this interface, including traffic counters of the root qdisc."""
        lines = self._tc("-s", "qdisc", "show", "dev", iface).stdout.splitlines()
        out = {"kind": "unknown", "rate_mbit": None, "sent_bytes": 0, "sent_packets": 0, "dropped": 0, "overlimits": 0}
        for i, ln in enumerate(lines):
            m = re.match(r"qdisc (\S+) \S+ root\b", ln)
            if not m:
                continue
            out["kind"] = m.group(1)
            r = re.search(r"\brate (\S+)", ln)
            out["rate_mbit"] = parse_tc_rate(r.group(1)) if r else None
            s = re.search(r"Sent (\d+) bytes (\d+) pkt \(dropped (\d+), overlimits (\d+)", " ".join(lines[i + 1:i + 3]))
            if s:
                out.update(zip(("sent_bytes", "sent_packets", "dropped", "overlimits"), map(int, s.groups())))
            break
        if out["kind"] == "htb":
            classes = self._tc("class", "show", "dev", iface, check=False).stdout
            r = re.search(r"class htb 1:1 .*?\brate (\S+)", classes)
            out["rate_mbit"] = parse_tc_rate(r.group(1)) if r else None
        return out

    def verify(self, iface: str) -> dict:
        """Compare what we saved with what the kernel enforces. enforced=True only when they really match."""
        saved, k = self.state().get(iface), self.kernel(iface)
        actual = f"{k['kind']}" + (f" rate {k['rate_mbit']:g} Mbit/s" if k["rate_mbit"] else "")
        if not saved:
            return {"enforced": False, "expected": "no saved limit", "actual": actual, "reason": None, "kernel": k}
        expected = f"{saved['kind']} rate {saved['rate_mbit']:g} Mbit/s"
        reason = None
        if k["kind"] != saved["kind"]:
            reason = f"saved configuration says {expected}, but the kernel root qdisc is {actual}"
        elif k["rate_mbit"] is None or abs(k["rate_mbit"] - saved["rate_mbit"]) > saved["rate_mbit"] * RATE_TOLERANCE:
            reason = f"saved configuration says {expected}, but the kernel has {actual}"
        return {"enforced": reason is None, "expected": expected, "actual": actual, "reason": reason, "kernel": k}

    def show(self, iface: str) -> dict:
        q = self._tc("qdisc", "show", "dev", iface).stdout
        c = self._tc("-s", "class", "show", "dev", iface, check=False).stdout
        f = self._tc("filter", "show", "dev", iface, check=False).stdout
        v = self.verify(iface)
        st = self.state().get(iface)
        return {"interface": iface, "root_qdisc": v["kernel"]["kind"], "ours": bool(st) and v["enforced"], "enforced": v["enforced"],
                "drift": v["reason"], "kernel": v["kernel"], "qdisc": q.strip().splitlines(), "classes": c.strip().splitlines(),
                "filters": f.strip().splitlines(), "configured": {k: x for k, x in (st or {}).items() if k != "commands"} or None}

    # -- apply
    def _commands(self, bw: BandwidthLimit) -> list[list[str]]:
        i = bw.interface
        if not bw.classes:
            burst_kb = max(2, int(bw.rate_mbit * 1000 / 8 / 100))      # ~10 ms of data at the target rate
            return [["qdisc", "add", "dev", i, "root", "tbf", "rate", _fmt(bw.rate_mbit),
                     "burst", f"{burst_kb}kb", "latency", "400ms"]]
        classes = list(bw.classes)
        names = {c.name for c in classes}
        if "default" not in names:
            left = bw.rate_mbit - bw.sum_class_rates
            if left <= 0:
                raise ValueError("classes use the whole rate; leave capacity for the default class")
            from .models import TrafficClass
            classes.append(TrafficClass(name="default", rate_mbit=left))
        cmds = [["qdisc", "add", "dev", i, "root", "handle", "1:", "htb", "default", "30"],
                ["class", "add", "dev", i, "parent", "1:", "classid", "1:1", "htb", "rate", _fmt(bw.rate_mbit), "ceil", _fmt(bw.rate_mbit)]]
        minor = 10
        for c in classes:
            cid = "30" if c.name == "default" else str(minor)
            if c.name != "default":
                minor += 10
            cmds.append(["class", "add", "dev", i, "parent", "1:1", "classid", f"1:{cid}", "htb", "rate", _fmt(c.rate_mbit),
                         "ceil", _fmt(c.ceil_mbit or c.rate_mbit),
                         "prio", str(c.priority)])
            if c.name == "default":
                continue
            m = c.match
            base = ["filter", "add", "dev", i, "protocol", "ip", "parent", "1:", "prio", "1", "u32"]
            extra = []
            if m.protocol:
                extra += ["match", "ip", "protocol", {"tcp": "6", "udp": "17", "icmp": "1"}[m.protocol], "0xff"]
            if m.src:
                extra += ["match", "ip", "src", m.src]
            if m.dport:   # server egress carries the service port as SOURCE port; ingress as destination port
                cmds.append(base + extra + ["match", "ip", "sport", str(m.dport), "0xffff", "flowid", f"1:{cid}"])
                cmds.append(base + extra + ["match", "ip", "dport", str(m.dport), "0xffff", "flowid", f"1:{cid}"])
            else:
                cmds.append(base + extra + ["flowid", f"1:{cid}"])
        return cmds

    def can_replace(self, iface: str) -> tuple[bool, str]:
        kind = self.root_kind(iface)
        saved = self.state().get(iface)
        if kind in FOREIGN_OK or kind == "unknown" or (saved and saved["kind"] == kind):
            return True, kind
        return False, f"interface {iface} already has a foreign root qdisc '{kind}'; refusing to overwrite it"

    def _remove_root(self, iface: str) -> None:
        if self.root_kind(iface) not in ("noqueue", "unknown"):
            self._tc("qdisc", "del", "dev", iface, "root", check=False)

    def set_limit(self, bw: BandwidthLimit) -> dict:
        ok, why = self.can_replace(bw.interface)
        if not ok:
            raise BackendError(why)
        cmds = self._commands(bw)
        self._remove_root(bw.interface)                                 # our old limit, or a default qdisc
        try:
            for c in cmds:
                self._tc(*c)
        except Exception:
            self._tc("qdisc", "del", "dev", bw.interface, "root", check=False)
            raise
        st = self.state()
        st[bw.interface] = {"rate_mbit": bw.rate_mbit, "kind": "htb" if bw.classes else "tbf",
                            "classes": [c.model_dump() for c in bw.classes], "commands": cmds}
        self.save_state(st)
        v = self.verify(bw.interface)                                   # read it back: a saved limit is not an enforced limit
        if not v["enforced"]:
            self.clear(bw.interface)
            raise BackendError(f"tc reported success but the limit is not in the kernel: {v['reason']}")
        return {"interface": bw.interface, "rate_mbit": bw.rate_mbit, "kind": st[bw.interface]["kind"], "commands": cmds, "kernel": v["actual"]}

    def clear(self, iface: str) -> bool:
        st = self.state()
        if iface not in st:
            return False
        self._remove_root(iface)
        kind = self.root_kind(iface)
        if kind in ("tbf", "htb"):
            raise BackendError(f"could not remove the {kind} qdisc from {iface}; it is still in the kernel")
        st.pop(iface)
        self.save_state(st)
        return True

    # -- reconciliation with the kernel
    def reconcile(self) -> list[dict]:
        """Forget saved limits that the kernel no longer enforces; returns what was lost."""
        lost, st = [], self.state()
        for iface, entry in list(st.items()):
            try:
                v = self.verify(iface)
            except BackendError as e:
                v = {"enforced": False, "reason": str(e)}
            if not v["enforced"]:
                lost.append({"interface": iface, "rate_mbit": entry.get("rate_mbit"), "kind": entry.get("kind"), "reason": v["reason"]})
                st.pop(iface)
        if lost:
            self.save_state(st)
        return lost

    def kernel_summary(self, ifaces: list[str]) -> dict:
        """Comparable view of the kernel (handles and counters left out, default qdiscs treated alike)."""
        out = {}
        for i in ifaces:
            try:
                k = self.kernel(i)
                out[i] = {"kind": "default" if k["kind"] in FOREIGN_OK else k["kind"], "rate_mbit": k["rate_mbit"]}
            except BackendError:
                out[i] = {"kind": "unavailable", "rate_mbit": None}
        return out

    # -- snapshots
    def snapshot(self) -> dict:
        return json.loads(json.dumps(self.state()))

    def restore(self, snap: dict) -> None:
        st = self.state()
        for iface in list(st):
            self.clear(iface)
        new = {}
        for iface, entry in snap.items():
            self._remove_root(iface)
            for c in entry["commands"]:
                self._tc(*c)
            new[iface] = entry
        self.save_state(new)
        for iface in new:
            v = self.verify(iface)
            if not v["enforced"]:
                raise BackendError(f"restore did not take effect on {iface}: {v['reason']}")
