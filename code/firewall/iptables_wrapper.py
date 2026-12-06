"""iptables wrapper. Works on ONE dedicated chain (NETASSIST) so unrelated rules are never touched.
Every rule we add carries a comment tag 'netassist:<change_id>' so it can be removed exactly."""
from __future__ import annotations

from core.backend import Backend, BackendError
from core.config import BASE_TAG, CHAIN
from .parse import parse_s_line, parse_spec


class IptablesWrapper:
    def __init__(self, backend: Backend, protected: dict | None = None):
        self.b = backend
        self.protected = protected or {}

    # -- low level
    def _ipt(self, *args, check=True):
        r = self.b.run("iptables", ["-w", *args])
        if check and r.rc != 0:
            raise BackendError(f"iptables {' '.join(args)} failed: {r.stderr.strip() or r.stdout.strip()}")
        return r

    def base_specs(self) -> list[list[str]]:
        """The chain is laid out as:  protected hosts/ports | allow-list | blocked sources | established TCP, related | everything else.
        Protected assets come first, so nothing below can harm them. Blocks sit above the established rule, so blocking a host also
        ends the sessions it has already opened. UDP is not in the established rule: once a server answers a UDP flow, conntrack
        calls it ESTABLISHED, and exempting it would let exactly those floods bypass every rate limit."""
        specs = []
        for item in self.protected.get("ips", []):
            specs.append(["-s", item["ip"], "-m", "comment", "--comment", BASE_TAG, "-j", "RETURN"])
        for item in self.protected.get("ports", []):
            specs.append(["-p", item["protocol"], "--dport", str(item["port"]), "-m", "comment", "--comment", BASE_TAG, "-j", "RETURN"])
        specs.append(["-p", "tcp", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-m", "comment", "--comment", BASE_TAG, "-j", "RETURN"])
        specs.append(["-m", "conntrack", "--ctstate", "RELATED", "-m", "comment", "--comment", BASE_TAG, "-j", "RETURN"])
        return specs

    def ensure_chain(self):
        if self._ipt("-S", CHAIN, check=False).rc != 0:
            self._ipt("-N", CHAIN)
        if self._ipt("-C", "INPUT", "-j", CHAIN, check=False).rc != 0:
            self._ipt("-I", "INPUT", "1", "-j", CHAIN)
        if not any(r["tag"] == BASE_TAG for r in self.list_rules()):
            for i, spec in enumerate(self.base_specs(), 1):
                self._ipt("-I", CHAIN, str(i), *spec)

    # -- reading
    def chain_exists(self) -> bool:
        r = self._ipt("-S", CHAIN, check=False)
        if r.rc not in (0, 1):            # 1 = no such chain; anything else (no binary, no permission) is a real error
            raise BackendError(f"iptables failed: {r.stderr.strip()}")
        return r.rc == 0

    def raw_lines(self) -> list[str]:
        """All '-A NETASSIST ...' lines, in order. A missing chain (fresh namespace, reset script) simply has no rules."""
        if not self.chain_exists():
            return []
        out = self._ipt("-S", CHAIN).stdout.splitlines()
        return [ln for ln in out if ln.startswith(f"-A {CHAIN} ")]

    def list_rules(self) -> list[dict]:
        rules = []
        for n, ln in enumerate(self.raw_lines(), 1):
            parsed = parse_s_line(ln)
            if not parsed:
                continue
            spec = parsed[1]
            r = parse_spec(spec)
            r.update({"num": n, "spec": spec, "is_base": r["tag"] == BASE_TAG})
            rules.append(r)
        return rules

    def agent_rules(self) -> list[dict]:
        return [r for r in self.list_rules() if not r["is_base"]]

    def counters(self) -> list[dict]:
        if not self.chain_exists():
            return []
        out = self._ipt("-L", CHAIN, "-n", "-v", "-x", "--line-numbers").stdout.splitlines()
        res = []
        for ln in out:
            t = ln.split()
            if t and t[0].isdigit() and len(t) >= 4:
                res.append({"num": int(t[0]), "pkts": int(float(t[1])), "bytes": int(float(t[2])), "target": t[3]})
        return res

    # -- writing
    def _slot(self, position: str, rules: list[dict]) -> int | None:
        """Line number to insert at for this section of the chain (see base_specs); None means append."""
        conntrack_at = next((r["num"] for r in rules if r["is_base"] and r["ctstate"]), None)
        if position == "top":          # allow-list: right after the protected hosts and ports
            n = 0
            for r in rules:
                if not r["is_base"] or r["ctstate"]:
                    break
                n += 1
            return n + 1
        if position == "block":
            return conntrack_at or sum(1 for r in rules if r["is_base"]) + 1
        if position == "before_limits":
            return max((r["num"] for r in rules if r["is_base"]), default=0) + 1
        if position == "before_established":
            # Insert after blocks and rate limits, immediately before ESTABLISHED/RELATED.
            return conntrack_at or sum(1 for r in rules if r["is_base"]) + 1
        return None

    def add(self, spec: list[str], position: str = "append", base_count: int | None = None) -> None:
        self.ensure_chain()
        slot = self._slot(position, self.list_rules())
        if slot:
            self._ipt("-I", CHAIN, str(slot), *spec)
        else:
            self._ipt("-A", CHAIN, *spec)

    def delete_tag(self, tag: str) -> list[dict]:
        """Delete every rule with this tag (highest number first). Returns removed rules with their old position."""
        removed = []
        for r in reversed([r for r in self.list_rules() if r["tag"] == tag and not r["is_base"]]):
            self._ipt("-D", CHAIN, str(r["num"]))
            removed.append({"spec": r["spec"], "position": r["num"]})
        return list(reversed(removed))

    def reinsert(self, items: list[dict]) -> None:
        for it in sorted(items, key=lambda x: x["position"]):
            n = len(self.list_rules())
            pos = min(it["position"], n + 1)
            self._ipt("-I", CHAIN, str(pos), *it["spec"])

    def flush_agent_rules(self) -> None:
        for r in reversed(self.agent_rules()):
            self._ipt("-D", CHAIN, str(r["num"]))

    # -- snapshots
    def snapshot(self) -> list[str]:
        """Agent (non-base) rules as '-A' lines; enough to rebuild our chain exactly."""
        return [ln for ln in self.raw_lines() if BASE_TAG not in ln]

    @staticmethod
    def _before_established(r: dict) -> bool:
        """TCP packet-rate limits are placed ahead of the ESTABLISHED rule (services.set_rate_limit); a restore must keep them there."""
        return r["protocol"] == "tcp" and bool(r["limit_pps"] or r["hashlimit_above_pps"]) and not r["syn"] and not r["connlimit_above"]

    def restore(self, lines: list[str]) -> None:
        self.ensure_chain()
        self.flush_agent_rules()
        early_tags: set[str] = set()                # tags whose rules go before ESTABLISHED (both halves of a global limit pair)
        for ln in lines:                      # order within a section is kept, because each rule goes in behind the previous one
            parsed = parse_s_line(ln)
            if not parsed:
                continue
            spec, rules = parsed[1], self.list_rules()
            r = parse_spec(spec)
            if self._before_established(r) and r["tag"]:
                early_tags.add(r["tag"])
            plain_accept = r["target"] == "ACCEPT" and not (r["limit_pps"] or r["hashlimit_above_pps"] or r["connlimit_above"])
            if r["tag"] in early_tags:
                slot = self._slot("before_established", rules)
            elif plain_accept or "--ctdir" in spec:
                slot = self._slot("block", rules)
            else:
                slot = None
            if slot:
                self._ipt("-I", CHAIN, str(slot), *spec)
            else:
                self._ipt("-A", CHAIN, *spec)
