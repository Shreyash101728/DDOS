"""Parsers for ping / iperf3 output."""
from __future__ import annotations

import json
import re


def parse_ping(text: str) -> dict:
    out = {"sent": 0, "received": 0, "loss_pct": 100.0, "rtt_min_ms": None, "rtt_avg_ms": None,
           "rtt_max_ms": None, "rtt_mdev_ms": None}
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?([\d.]+)% packet loss", text, re.S)
    if m:
        out["sent"], out["received"], out["loss_pct"] = int(m.group(1)), int(m.group(2)), float(m.group(3))
    m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms", text)
    if m:
        out["rtt_min_ms"], out["rtt_avg_ms"], out["rtt_max_ms"], out["rtt_mdev_ms"] = (float(x) for x in m.groups())
    return out


def parse_iperf_json(text: str, reverse: bool = True, udp: bool = False) -> dict:
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return {"ok": False, "error": "iperf3 returned no JSON (is the server running?)"}
    if "error" in d:
        return {"ok": False, "error": d["error"]}
    end = d.get("end", {})
    if udp:
        s = end.get("sum", {})
        return {"ok": True, "mbit": round(s.get("bits_per_second", 0) / 1e6, 2), "loss_pct": s.get("lost_percent"),
                "jitter_ms": s.get("jitter_ms")}
    s = end.get("sum_received" if reverse else "sum_sent", end.get("sum_received", {}))
    sent = end.get("sum_sent", {})
    return {"ok": True, "mbit": round(s.get("bits_per_second", 0) / 1e6, 2), "retransmits": sent.get("retransmits")}
