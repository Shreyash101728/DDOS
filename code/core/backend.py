"""Execution backends.

RealBackend  : runs allowlisted binaries (iptables, tc, ping, iperf3, ss, conntrack) with shell=False and timeouts,
               and reads /proc for measurements. Use inside the lab container (needs NET_ADMIN).
FakeBackend  : an in-memory simulation of the Linux pieces we touch (iptables chain, tc qdiscs, traffic flows).
               Lets all logic (policy, transactions, rollback, playbooks, agent) be tested without root.

Both expose the same interface, so the layers above never know which one they use.
THIS FILE is the only place that spawns processes."""
from __future__ import annotations

import collections
import json
import re
import shlex
import socket
import subprocess
import threading
import time
from dataclasses import dataclass

from firewall.parse import parse_spec, rule_matches

ALLOWED_BINARIES = {"iptables", "tc", "ping", "iperf3", "ss", "conntrack"}


@dataclass
class CommandResult:
    rc: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.rc == 0


class BackendError(RuntimeError):
    pass


class Backend:
    name = "base"

    def run(self, binary: str, args: list[str], timeout: float = 10, stdin: str | None = None) -> CommandResult:
        raise NotImplementedError

    def sleep(self, seconds: float) -> None:
        raise NotImplementedError

    def interfaces(self) -> list[dict]:
        raise NotImplementedError

    def sample_interface(self, iface: str, window: float) -> dict:
        raise NotImplementedError

    def sample_traffic(self, iface: str, window: float, top_n: int = 5) -> dict:
        raise NotImplementedError

    def connections(self) -> dict:
        raise NotImplementedError

    def _check(self, binary: str, args: list[str]) -> None:
        if binary not in ALLOWED_BINARIES:
            raise BackendError(f"binary not allowed: {binary}")
        if not all(isinstance(a, str) for a in args):
            raise BackendError("all arguments must be strings")


# --------------------------------------------------------------------------------------
# Real backend
# --------------------------------------------------------------------------------------
class RealBackend(Backend):
    name = "real"

    def run(self, binary, args, timeout=10, stdin=None):
        self._check(binary, args)
        try:
            p = subprocess.run([binary, *args], capture_output=True, text=True, timeout=timeout,
                               input=stdin, shell=False)
            return CommandResult(p.returncode, p.stdout, p.stderr)
        except FileNotFoundError:
            return CommandResult(127, "", f"{binary}: command not found")
        except subprocess.TimeoutExpired:
            return CommandResult(124, "", f"{binary}: timed out after {timeout}s")

    def sleep(self, seconds):
        time.sleep(seconds)

    def interfaces(self):
        import psutil
        out = []
        for name, addrs in psutil.net_if_addrs().items():
            v4 = [a.address for a in addrs if a.family == socket.AF_INET]
            out.append({"name": name, "ipv4": v4[0] if v4 else None})
        return out

    @staticmethod
    def _proc_dev(iface):
        with open("/proc/net/dev") as f:
            for line in f:
                if line.strip().startswith(iface + ":"):
                    v = line.split(":", 1)[1].split()
                    return {"rx_bytes": int(v[0]), "rx_packets": int(v[1]), "rx_errors": int(v[2]),
                            "rx_drops": int(v[3]), "tx_bytes": int(v[8]), "tx_packets": int(v[9])}
        raise BackendError(f"interface {iface} not found")

    @staticmethod
    def _snmp():
        with open("/proc/net/snmp") as f:
            lines = f.read().splitlines()
        out = {}
        for h, v in zip(lines[::2], lines[1::2]):
            proto = h.split(":")[0]
            out[proto] = dict(zip(h.split()[1:], map(int, v.split()[1:])))
        return out

    def sample_interface(self, iface, window):
        a, t0 = self._proc_dev(iface), time.monotonic()
        time.sleep(window)
        b, el = self._proc_dev(iface), time.monotonic() - t0     # divide by the real elapsed time, not the requested one
        d = {k: b[k] - a[k] for k in a}
        return {"iface": iface, "window_s": window, "elapsed_s": round(el, 3), "rx_pps": d["rx_packets"] / el,
                "rx_bps": d["rx_bytes"] * 8 / el, "tx_pps": d["tx_packets"] / el,
                "tx_bps": d["tx_bytes"] * 8 / el, "rx_errors": d["rx_errors"], "rx_drops": d["rx_drops"]}

    def _capture(self, iface, window, own):
        """Per-source view of arriving packets, read from an AF_PACKET socket (before the firewall). Needs NET_RAW.
        Parses only the IP/L4 headers, so it keeps up with rates that a per-packet Python dissector cannot."""
        src, ports, protos, n = collections.Counter(), collections.Counter(), collections.Counter(), 0
        names = {1: "icmp", 6: "tcp", 17: "udp"}
        own = {socket.inet_aton(i) for i in own}
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
            sock.bind((iface, 0))
            sock.settimeout(0.1)
            end = time.monotonic() + window
            while time.monotonic() < end:
                try:
                    pkt, addr = sock.recvfrom(64)
                except TimeoutError:
                    continue
                if addr[2] == 4 or len(pkt) < 34 or pkt[30:34] not in own:   # 4 = PACKET_OUTGOING
                    continue
                n += 1
                src[pkt[26:30]] += 1
                proto = pkt[23]
                protos[names.get(proto, "other")] += 1
                if proto in (6, 17):
                    off = 14 + (pkt[14] & 0x0F) * 4
                    if len(pkt) >= off + 4 and not (pkt[20] & 0x1F or pkt[21]):   # not a later fragment
                        ports[int.from_bytes(pkt[off + 2:off + 4], "big")] += 1
        finally:
            sock.close()
        return n, {socket.inet_ntoa(k): v for k, v in src.items()}, ports, protos

    def sample_traffic(self, iface, window, top_n=5):
        own = {i["ipv4"] for i in self.interfaces() if i["ipv4"]}
        s1, d1, t0 = self._snmp(), self._proc_dev(iface), time.monotonic()
        try:
            n, sources, ports, protos = self._capture(iface, window, own)
            view = "af_packet"
        except OSError as e:  # no NET_RAW / not root: protocol totals still come from the counters below
            n, sources, ports, protos, view = 0, {}, {}, {}, f"unavailable ({e}); needs root with NET_RAW"
            time.sleep(window)
        s2, d2, el = self._snmp(), self._proc_dev(iface), time.monotonic() - t0
        # UDP datagrams to a closed port or a full socket passed the firewall too: they count as accepted (and are the usual flood).
        udp = sum(s2["Udp"][k] - s1["Udp"][k] for k in ("InDatagrams", "NoPorts", "InErrors"))
        acc = {"tcp": (s2["Tcp"]["InSegs"] - s1["Tcp"]["InSegs"]) / el, "udp": udp / el,
               "icmp": (s2["Icmp"]["InMsgs"] - s1["Icmp"]["InMsgs"]) / el}
        rx = d2["rx_packets"] - d1["rx_packets"]
        ratio = min(1.0, n / rx) if rx and n else 0.0
        scale = 1 / (el * ratio) if ratio else 0.0                 # scale the sample up to the exact interface count
        total = sum(sources.values()) or 1
        return {
            "elapsed_s": round(el, 3),
            "offered": {"pps": rx / el, "bps": (d2["rx_bytes"] - d1["rx_bytes"]) * 8 / el,
                        "by_proto": {k: v * scale for k, v in protos.items()} if view == "af_packet" else None},
            "accepted": {"pps": sum(acc.values()), "by_proto": acc},
            "dropped_pps": None,  # filled by monitoring from iptables counters
            "sources": [{"ip": ip, "pps": c * scale, "share_pct": round(100 * c / total, 1)}
                        for ip, c in collections.Counter(sources).most_common(top_n)],
            "ports": [{"port": p, "pps": c * scale} for p, c in collections.Counter(ports).most_common(top_n)],
            "source_view": view, "capture_ratio": round(ratio, 3),
        }

    def connections(self):
        import psutil
        states, per_src, listening = collections.Counter(), collections.Counter(), set()
        for c in psutil.net_connections(kind="inet"):
            if c.status == "LISTEN":
                listening.add(c.laddr.port)
            elif c.type == 1:
                states[c.status] += 1
                if c.raddr:
                    per_src[c.raddr.ip] += 1
        return {"states": dict(states), "per_source": dict(per_src.most_common(20)), "listening": sorted(listening)}


# --------------------------------------------------------------------------------------
# Fake (simulated) backend
# --------------------------------------------------------------------------------------
def _mbit(token: str) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(bit|kbit|mbit|gbit)", token.lower())
    if not m:
        raise ValueError(token)
    return float(m.group(1)) * {"bit": 1e-6, "kbit": 1e-3, "mbit": 1.0, "gbit": 1e3}[m.group(2)]


class FakeBackend(Backend):
    """In-memory model of: iptables INPUT/NETASSIST chains, tc qdiscs, traffic flows, services.

    Fidelity notes: packets are modelled as rates (pps). Rule evaluation is first-match with
    limit/hashlimit/connlimit semantics approximated per flow. NEW packets only (conntrack is not modelled)."""
    name = "fake"
    CAPACITY_PPS = 100_000.0  # packets/sec the simulated server can process before degrading

    def __init__(self, server_ip="172.30.0.10", client_ip="172.30.0.20", link_mbit=1000.0, iface="eth0"):
        self.server_ip, self.client_ip, self.link_mbit, self.iface = server_ip, client_ip, link_mbit, iface
        self.chains: dict[str, list[dict]] = {"INPUT": [], "NETASSIST": None}  # NETASSIST created by -N
        del self.chains["NETASSIST"]
        self.tc: dict[str, dict] = {}
        self.flows: dict[str, dict] = {}
        self.sim_time = 0.0
        self.services_down: set[int] = set()
        self.listening = [22, 80, 5201, 8000]
        self.lock = threading.RLock()
        self.log: list[str] = []  # every command run, for tests

    # ---- flows -------------------------------------------------------------------
    def add_flow(self, name, src, protocol, dport, pps, size=512, syn=False):
        self.flows[name] = {"src": src, "protocol": protocol, "dport": dport, "pps": float(pps), "size": size, "syn": syn}

    def stop_flow(self, name):
        self.flows.pop(name, None)

    def add_legit_traffic(self):
        self.add_flow("legit_http", self.client_ip, "tcp", 80, 20, 800)
        self.add_flow("legit_ping", self.client_ip, "icmp", None, 1, 84)
        self.add_flow("legit_ssh", self.client_ip, "tcp", 22, 2, 120)

    # ---- rule evaluation --------------------------------------------------------------
    def _chain_active(self) -> bool:
        return "NETASSIST" in self.chains and any(r["parsed"]["target"] == "NETASSIST" for r in self.chains["INPUT"])

    def _evaluate(self, src, protocol, dport, pps, syn=False, dt=0.0, size=512):
        """Returns (accepted_pps, dropped_pps). Updates rule counters when dt > 0."""
        if not self._chain_active():
            return pps, 0.0
        remaining, passed, dropped = float(pps), 0.0, 0.0
        for r in self.chains["NETASSIST"]:
            p = r["parsed"]
            if remaining <= 1e-9:
                break
            if not rule_matches(p, src, protocol, dport, syn):
                continue
            t = p["target"]
            drop_now = 0.0
            if p["hashlimit_above_pps"] is not None:
                if t in ("DROP", "REJECT"):
                    drop_now = max(0.0, remaining - p["hashlimit_above_pps"])
            elif p["connlimit_above"] is not None:
                if t in ("DROP", "REJECT"):
                    drop_now = max(0.0, remaining - p["connlimit_above"])
            elif p["limit_pps"] is not None:
                if t in ("ACCEPT", "RETURN"):
                    ok = min(remaining, p["limit_pps"]); passed += ok; remaining -= ok
                    continue
            elif t in ("ACCEPT", "RETURN"):
                passed += remaining; remaining = 0.0
                break
            elif t in ("DROP", "REJECT"):
                drop_now = remaining
            if drop_now > 0:
                dropped += drop_now; remaining -= drop_now
                r["pkts"] += drop_now * dt; r["bytes"] += drop_now * dt * size
        return passed + remaining, dropped

    def advance(self, dt: float):
        with self.lock:
            self.sim_time += dt
            for f in self.flows.values():
                self._evaluate(f["src"], f["protocol"], f["dport"], f["pps"], f["syn"], dt=dt, size=f["size"])

    def sleep(self, seconds):
        self.advance(seconds)

    def _totals(self):
        off = acc = 0.0
        off_b = acc_b = 0.0
        by_off, by_acc = collections.Counter(), collections.Counter()
        for f in self.flows.values():
            a, d = self._evaluate(f["src"], f["protocol"], f["dport"], f["pps"], f["syn"])
            off += f["pps"]; acc += a
            off_b += f["pps"] * f["size"] * 8; acc_b += a * f["size"] * 8
            by_off[f["protocol"]] += f["pps"]; by_acc[f["protocol"]] += a
        return off, acc, off_b, acc_b, by_off, by_acc

    def load_factor(self) -> float:
        return self._totals()[1] / self.CAPACITY_PPS

    def flow_acceptance(self, src, protocol, dport, hypothetical_pps=None, syn=False) -> float:
        """Fraction of a legitimate flow's packets that get through (1.0 = fully served)."""
        flows = [f for f in self.flows.values() if f["src"] == src and f["protocol"] == protocol and f["dport"] == dport]
        pps = sum(f["pps"] for f in flows) or hypothetical_pps or (20.0 if dport == 80 else 2.0)
        a, _ = self._evaluate(src, protocol, dport, pps, syn)
        ratio = a / pps if pps else 1.0
        load = self.load_factor()
        return ratio / load if load > 1 else ratio

    def egress_cap_mbit(self, iface, service_port=5201) -> float:
        """Max server->client rate for traffic of a service port (filters match sport or dport)."""
        q = self.tc.get(iface)
        if not q:
            return self.link_mbit
        if q["kind"] == "tbf":
            return q["rate"]
        flowid = next((f["flowid"] for f in q["filters"]
                       if service_port in (f["match"].get("sport"), f["match"].get("dport"))), q["default"])
        cls = q["classes"].get(flowid)
        return cls["ceil"] if cls else q["root_rate"]

    # ---- measurement interface ---------------------------------------------------------
    def interfaces(self):
        return [{"name": self.iface, "ipv4": self.server_ip}, {"name": "lo", "ipv4": "127.0.0.1"}]

    def sample_interface(self, iface, window):
        self.sleep(window)
        off, acc, off_b, acc_b, *_ = self._totals()
        return {"iface": iface, "window_s": window, "rx_pps": off, "rx_bps": off_b, "tx_pps": acc * 0.5,
                "tx_bps": acc_b * 0.1, "rx_errors": 0, "rx_drops": 0}

    def sample_traffic(self, iface, window, top_n=5):
        self.sleep(window)
        off, acc, off_b, acc_b, by_off, by_acc = self._totals()
        src = collections.Counter()
        ports = collections.Counter()
        for f in self.flows.values():
            src[f["src"]] += f["pps"]
            if f["dport"]:
                ports[f["dport"]] += f["pps"]
        total = sum(src.values()) or 1.0
        return {"offered": {"pps": off, "bps": off_b, "by_proto": dict(by_off)},
                "accepted": {"pps": acc, "by_proto": dict(by_acc)}, "dropped_pps": max(0.0, off - acc),
                "sources": [{"ip": ip, "pps": v, "share_pct": round(100 * v / total, 1)} for ip, v in src.most_common(top_n)],
                "ports": [{"port": p, "pps": v} for p, v in ports.most_common(top_n)], "source_view": "simulation"}

    def connections(self):
        syn_by_src = collections.Counter()
        for f in self.flows.values():
            if f["syn"]:
                a, _ = self._evaluate(f["src"], f["protocol"], f["dport"], f["pps"], True)
                syn_by_src[f["src"]] += int(a * 2)  # half-open entries live ~2s
        return {"states": {"ESTABLISHED": 3, "SYN_RECV": sum(syn_by_src.values()), "TIME_WAIT": 4},
                "per_source": {self.client_ip: 3, **syn_by_src}, "listening": [p for p in self.listening if p not in self.services_down]}

    # ---- simulated probes (used by FakeProber) ------------------------------------------
    def sim_ping(self, source, count=3):
        ratio = self.flow_acceptance(source, "icmp", None, hypothetical_pps=1.0)
        load = self.load_factor()
        if ratio < 0.5:
            return {"ok": False, "sent": count, "received": 0, "loss_pct": 100.0, "rtt_avg_ms": None, "error": "no reply"}
        rtt = round(0.4 * (1 + 30 * load), 2)
        return {"ok": True, "sent": count, "received": count, "loss_pct": round((1 - ratio) * 100, 1),
                "rtt_min_ms": rtt, "rtt_avg_ms": rtt, "rtt_max_ms": rtt}

    def sim_tcp(self, source, port):
        if port in self.services_down or port not in self.listening:
            return {"ok": False, "error": "connection refused"}
        if self.flow_acceptance(source, "tcp", port, syn=True) < 0.5:
            return {"ok": False, "error": "timed out"}
        return {"ok": True, "connect_ms": round(0.5 * (1 + 30 * self.load_factor()), 2)}

    def sim_http(self, source):
        if 80 in self.services_down:
            return {"ok": False, "status": 0, "error": "connection refused"}
        ratio = self.flow_acceptance(source, "tcp", 80, syn=True)
        if ratio < 0.5:
            return {"ok": False, "status": 0, "error": "timed out"}
        t = 5 * (1 + 30 * self.load_factor()) * (3 if ratio < 0.9 else 1)
        return {"ok": True, "status": 200, "time_ms": round(t, 2)}

    def sim_iperf(self, source, duration=3, reverse=True):
        if self.flow_acceptance(source, "tcp", 5201, syn=True) < 0.5:
            return {"ok": False, "error": "unable to connect to server"}
        cap = self.egress_cap_mbit(self.iface) if reverse else self.link_mbit
        mbit = cap * 0.95 * (1 - min(0.8, self.load_factor()))
        if reverse and self.tc.get(self.iface):
            self.tc[self.iface]["sent"] = self.tc[self.iface].get("sent", 0) + mbit * 1e6 / 8 * duration
        return {"ok": True, "mbit": round(mbit, 2), "retransmits": 0}

    # ---- command execution -----------------------------------------------------------
    def run(self, binary, args, timeout=10, stdin=None):
        self._check(binary, args)
        with self.lock:
            self.log.append(shlex.join([binary, *args]))
            try:
                if binary == "iptables":
                    return self._ipt(list(args))
                if binary == "tc":
                    return self._tc(list(args))
                if binary == "ping":
                    return self._ping(list(args))
                if binary == "iperf3":
                    r = self.sim_iperf(self.client_ip, reverse="-R" in args)
                    if not r["ok"]:
                        return CommandResult(1, json.dumps({"error": r["error"]}), "")
                    bps = r["mbit"] * 1e6
                    return CommandResult(0, json.dumps({"end": {"sum_received": {"bits_per_second": bps},
                                                                "sum_sent": {"bits_per_second": bps, "retransmits": 0}}}), "")
                return CommandResult(0, "", "")  # ss / conntrack: nothing to report
            except (ValueError, IndexError) as e:
                return CommandResult(2, "", f"simulated {binary}: bad arguments: {e}")

    def _ping(self, args):
        target = args[-1]
        known = {self.server_ip, self.client_ip, "172.30.0.66", "172.30.0.5", "172.30.0.1"}
        n = int(args[args.index("-c") + 1]) if "-c" in args else 3
        if target not in known:
            return CommandResult(1, f"{n} packets transmitted, 0 received, 100% packet loss", "")
        return CommandResult(0, f"{n} packets transmitted, {n} received, 0% packet loss, time 2ms\n"
                                f"rtt min/avg/max/mdev = 0.300/0.400/0.500/0.050 ms\n", "")

    # -- iptables
    def _ipt(self, a):
        while a and a[0] in ("-t", "-w"):
            a = a[2:] if a[0] == "-t" else a[1:]
        op = a[0]
        if op == "-N":
            if a[1] in self.chains:
                return CommandResult(1, "", "iptables: Chain already exists.")
            self.chains[a[1]] = []
            return CommandResult(0)
        if op == "-X":
            self.chains.pop(a[1], None)
            return CommandResult(0)
        if op == "-F":
            if a[1] not in self.chains:
                return CommandResult(1, "", "iptables: No chain/target/match by that name.")
            self.chains[a[1]].clear()
            return CommandResult(0)
        if op in ("-C", "-I", "-A", "-D"):
            chain = a[1]
            if chain not in self.chains:
                return CommandResult(1, "", "iptables: No chain/target/match by that name.")
            rest = a[2:]
            rules = self.chains[chain]
            if op == "-C":
                return CommandResult(0 if any(r["spec"] == rest for r in rules) else 1, "", "")
            if op == "-D":
                if rest and rest[0].isdigit():
                    i = int(rest[0]) - 1
                    if 0 <= i < len(rules):
                        rules.pop(i); return CommandResult(0)
                else:
                    for i, r in enumerate(rules):
                        if r["spec"] == rest:
                            rules.pop(i); return CommandResult(0)
                return CommandResult(1, "", "iptables: Bad rule (does a matching rule exist in that chain?).")
            pos = None
            if op == "-I":
                pos = 0
                if rest and rest[0].isdigit():
                    pos = int(rest[0]) - 1; rest = rest[1:]
            parsed = parse_spec(rest)
            if parsed["target"] is None:
                return CommandResult(2, "", "iptables: rule has no target (-j)")
            rule = {"spec": list(rest), "parsed": parsed, "pkts": 0.0, "bytes": 0.0}
            rules.insert(pos, rule) if pos is not None else rules.append(rule)
            return CommandResult(0)
        if op == "-S":
            chains = [a[1]] if len(a) > 1 and not a[1].startswith("-") else list(self.chains)
            out = []
            for c in chains:
                if c not in self.chains:
                    return CommandResult(1, "", "iptables: No chain/target/match by that name.")
                out.append(f"-P {c} ACCEPT" if c == "INPUT" else f"-N {c}")
                out += [f"-A {c} {shlex.join(r['spec'])}" for r in self.chains[c]]
            return CommandResult(0, "\n".join(out) + "\n")
        if op == "-L":
            c = a[1]
            if c not in self.chains:
                return CommandResult(1, "", "iptables: No chain/target/match by that name.")
            out = [f"Chain {c} (1 references)", "num   pkts bytes target     prot opt in     out     source               destination"]
            for i, r in enumerate(self.chains[c], 1):
                p = r["parsed"]
                out.append(f"{i:<4} {int(r['pkts']):>6} {int(r['bytes']):>6} {p['target']:<10} {p['protocol'] if p['protocol']!='any' else 'all':<4} --  *      *       "
                           f"{p['src'] or '0.0.0.0/0':<20} {p['dst'] or '0.0.0.0/0'}")
            return CommandResult(0, "\n".join(out) + "\n")
        return CommandResult(2, "", f"iptables: unsupported operation in simulation: {op}")

    # -- tc
    def _tc(self, a):
        stats = "-s" in a
        a = [x for x in a if x not in ("-s", "-j", "-d", "-p")]
        obj, op = a[0], a[1]
        iface = a[a.index("dev") + 1]
        q = self.tc.get(iface)
        if obj == "qdisc" and op == "show":
            line2 = f" Sent {int((q or {}).get('sent', 0))} bytes {int((q or {}).get('sent', 0) / 1500)} pkt (dropped 0, overlimits 0 requeues 0) \n" if stats else ""
            if not q:
                return CommandResult(0, "qdisc noqueue 0: root refcnt 2 \n" + line2)
            if q["kind"] == "tbf":
                return CommandResult(0, f"qdisc tbf 8001: root refcnt 2 rate {q['rate']:g}Mbit burst {q['burst']} lat 400ms \n" + line2)
            return CommandResult(0, f"qdisc htb 1: root refcnt 2 r2q 10 default {q['default'].split(':')[1]} direct_packets_stat 0\n" + line2)
        if obj == "qdisc" and op == "add":
            if q:
                return CommandResult(2, "", "RTNETLINK answers: File exists")
            if "tbf" in a:
                self.tc[iface] = {"kind": "tbf", "rate": _mbit(a[a.index("rate") + 1]), "burst": a[a.index("burst") + 1]}
            elif "htb" in a:
                dflt = "1:" + a[a.index("default") + 1]
                self.tc[iface] = {"kind": "htb", "default": dflt, "classes": {}, "filters": [], "root_rate": self.link_mbit}
            else:
                return CommandResult(2, "", "unsupported qdisc kind in simulation")
            return CommandResult(0)
        if obj == "qdisc" and op == "del":
            if not q:
                return CommandResult(2, "", "Error: Cannot delete qdisc with handle of zero.")
            del self.tc[iface]
            return CommandResult(0)
        if obj == "class" and op == "add":
            if not q or q["kind"] != "htb":
                return CommandResult(2, "", "Error: Parent Qdisc doesn't exists.")
            cid = a[a.index("classid") + 1]
            rate = _mbit(a[a.index("rate") + 1])
            ceil = _mbit(a[a.index("ceil") + 1]) if "ceil" in a else rate
            q["classes"][cid] = {"rate": rate, "ceil": ceil}
            if cid == "1:1":
                q["root_rate"] = ceil
            return CommandResult(0)
        if obj == "class" and op == "show":
            out = ""
            if q and q["kind"] == "htb":
                out = "".join(f"class htb {cid} parent 1: rate {c['rate']:g}Mbit ceil {c['ceil']:g}Mbit\n" for cid, c in q["classes"].items())
            return CommandResult(0, out)
        if obj == "filter" and op == "add":
            if not q or q["kind"] != "htb":
                return CommandResult(2, "", "Error: Parent Qdisc doesn't exists.")
            match = {}
            i = a.index("match")
            while i < len(a) and a[i] == "match":
                field, val = a[i + 2], a[i + 3]
                if field not in ("dport", "sport", "protocol", "src"):
                    return CommandResult(2, "", f"unsupported u32 field in simulation: {field}")
                match[field] = int(val) if field in ("dport", "sport", "protocol") else val
                i += 4
                while i < len(a) and a[i] not in ("match", "flowid"):
                    i += 1
            q["filters"].append({"match": match, "flowid": a[a.index("flowid") + 1]})
            return CommandResult(0)
        if obj == "filter" and op == "show":
            out = ""
            if q and q.get("filters"):
                out = "".join(f"filter parent 1: protocol ip pref 1 u32 flowid {f['flowid']} match {f['match']}\n" for f in q["filters"])
            return CommandResult(0, out)
        return CommandResult(2, "", f"unsupported tc command in simulation: {' '.join(a[:2])}")
