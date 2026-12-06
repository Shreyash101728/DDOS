"""Parsing of iptables rule specs (shared by the real wrapper and the simulated kernel)."""
from __future__ import annotations

import ipaddress
import re

_UNIT = {"s": 1, "sec": 1, "second": 1, "m": 60, "min": 60, "minute": 60, "h": 3600, "hour": 3600, "d": 86400, "day": 86400}


def parse_rate(value) -> float:
    """'500/second' -> 500.0 ; '30/min' -> 0.5 ; 200 -> 200.0 (packets per second)."""
    if isinstance(value, (int, float)):
        return float(value)
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(?:/\s*([a-zA-Z]+))?\s*", str(value))
    if not m:
        raise ValueError(f"invalid rate: {value!r} (use e.g. 500/second)")
    n, unit = float(m.group(1)), (m.group(2) or "s").lower()
    if unit not in _UNIT:
        raise ValueError(f"invalid rate unit: {unit!r}")
    return n / _UNIT[unit]


def rate_to_iptables(pps: float) -> str:
    """Render pps as an iptables rate (per second when integer-valued, else per minute)."""
    if pps >= 1 and float(pps).is_integer():
        return f"{int(pps)}/second"
    per_min = max(1, round(pps * 60))
    return f"{per_min}/minute"


def norm_net(value: str | None) -> str | None:
    if value in (None, "", "0.0.0.0/0", "anywhere"):
        return None
    return str(ipaddress.ip_network(value, strict=False))


_SKIP2 = {"--hashlimit-name", "--hashlimit-mode", "--hashlimit-srcmask", "--hashlimit-dstmask",
          "--connlimit-mask", "--reject-with", "--hashlimit-htable-max", "--sport", "-o", "--ctstate-x"}


def parse_spec(tokens: list[str]) -> dict:
    """Parse the rule part of an iptables line (everything after '-A CHAIN')."""
    r = {"src": None, "dst": None, "protocol": "any", "dport": None, "target": None, "tag": None,
         "limit_pps": None, "limit_burst": None, "hashlimit_above_pps": None, "hashlimit_burst": None,
         "connlimit_above": None, "syn": False, "ctstate": None, "iface_in": None}
    t, i = list(tokens), 0
    while i < len(t):
        a = t[i]
        nxt = t[i + 1] if i + 1 < len(t) else None
        if a in ("-s", "--source"):
            r["src"] = norm_net(nxt); i += 2
        elif a in ("-d", "--destination"):
            r["dst"] = norm_net(nxt); i += 2
        elif a in ("-p", "--protocol"):
            r["protocol"] = "any" if nxt == "all" else nxt; i += 2
        elif a == "--dport":
            r["dport"] = int(nxt); i += 2
        elif a == "-i":
            r["iface_in"] = nxt; i += 2
        elif a == "-j":
            r["target"] = nxt; i += 2
        elif a == "--comment":
            r["tag"] = nxt; i += 2
        elif a == "--limit":
            r["limit_pps"] = parse_rate(nxt); i += 2
        elif a == "--limit-burst":
            r["limit_burst"] = int(nxt); i += 2
        elif a == "--hashlimit-above":
            r["hashlimit_above_pps"] = parse_rate(nxt); i += 2
        elif a == "--hashlimit-burst":
            r["hashlimit_burst"] = int(nxt); i += 2
        elif a == "--connlimit-above":
            r["connlimit_above"] = int(nxt); i += 2
        elif a == "--ctstate":
            r["ctstate"] = nxt; i += 2
        elif a == "--syn":
            r["syn"] = True; i += 1
        elif a == "--tcp-flags":
            if i + 2 < len(t) and t[i + 2] == "SYN":
                r["syn"] = True
            i += 3
        elif a in _SKIP2:
            i += 2
        else:
            i += 1  # '-m', module names and other flags without interesting values
    return r


def parse_s_line(line: str) -> tuple[str, list[str]] | None:
    """'-A NETASSIST -s 1.2.3.4/32 -j DROP' -> ('NETASSIST', ['-s', ...]); None for non -A lines."""
    import shlex
    toks = shlex.split(line)
    if len(toks) >= 2 and toks[0] == "-A":
        return toks[1], toks[2:]
    return None


def covers(net: str | None, ip: str | None) -> bool:
    """Does CIDR/IP `net` cover address/CIDR `ip`? None (any) covers everything."""
    if net is None:
        return True
    if ip is None:
        return False
    return ipaddress.ip_network(ip, strict=False).subnet_of(ipaddress.ip_network(net, strict=False))


def rule_matches(rule: dict, src: str, protocol: str, dport: int | None, syn: bool = False) -> bool:
    """Would this rule match a packet (used by the simulated kernel)?"""
    if rule["ctstate"]:  # simulation only evaluates NEW packets
        return "NEW" in rule["ctstate"].split(",")
    if rule["src"] is not None and not covers(rule["src"], src):
        return False
    if rule["protocol"] not in ("any", protocol):
        return False
    if rule["dport"] is not None and rule["dport"] != dport:
        return False
    if rule["syn"] and not syn:
        return False
    return True
