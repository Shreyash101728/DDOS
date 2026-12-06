"""Measurement functions. Return plain dicts; contain no policy or decisions."""
from __future__ import annotations

from core.backend import Backend

DROP_TARGETS = ("DROP", "REJECT")


def interface_stats(backend: Backend, iface: str, window: float, link_mbit: float) -> dict:
    s = backend.sample_interface(iface, window)
    s["rx_mbit"] = round(s["rx_bps"] / 1e6, 3)
    s["tx_mbit"] = round(s["tx_bps"] / 1e6, 3)
    s["rx_utilization_pct"] = round(100 * s["rx_bps"] / (link_mbit * 1e6), 2)
    s["tx_utilization_pct"] = round(100 * s["tx_bps"] / (link_mbit * 1e6), 2)
    s["link_mbit_assumed"] = link_mbit
    return s


def traffic_stats(backend: Backend, fw, iface: str, window: float, top_n: int = 5, tc=None) -> dict:
    """offered = what arrived at the interface; accepted = what the server processes after the firewall."""
    c1 = {c["num"]: c for c in fw.counters()} if fw else {}
    q1 = tc.kernel(iface) if tc else None
    t = backend.sample_traffic(iface, window, top_n)
    elapsed = t.get("elapsed_s") or window
    if t.get("dropped_pps") is None and fw:
        c2 = fw.counters()
        t["dropped_pps"] = sum(max(0, c["pkts"] - c1.get(c["num"], {"pkts": 0})["pkts"])
                               for c in c2 if c["target"] in DROP_TARGETS) / elapsed
    if tc:                                 # packets shaped away on the way OUT; a different counter from firewall drops on the way in
        q2 = tc.kernel(iface)
        t["egress"] = {"qdisc": q2["kind"], "dropped_pps": max(0, q2["dropped"] - q1["dropped"]) / elapsed if q1["kind"] == q2["kind"] else 0.0,
                       "sent_mbit": max(0, q2["sent_bytes"] - q1["sent_bytes"]) * 8 / elapsed / 1e6 if q1["kind"] == q2["kind"] else 0.0}
    t["idle"] = t["offered"]["pps"] == 0 and t["accepted"]["pps"] == 0
    t["window_s"] = window
    t["iface"] = iface
    return t


def active_connections(backend: Backend) -> dict:
    c = backend.connections()
    c["total"] = sum(c["states"].values())
    return c


def build_metrics(backend: Backend, fw, iface: str, window: float, link_mbit: float) -> dict:
    """Flat metrics used by conditions/detector."""
    ist = interface_stats(backend, iface, window, link_mbit)
    ts = traffic_stats(backend, fw, iface, window)
    conns = active_connections(backend)
    acc = ts["accepted"]["by_proto"] or {}
    off = ts["offered"]["by_proto"] or {}
    top = ts["sources"][0] if ts["sources"] else None
    return {
        "total_pps": round(ts["accepted"]["pps"], 1), "offered_pps": round(ts["offered"]["pps"], 1),
        "dropped_pps": round(ts["dropped_pps"] or 0, 1),
        "udp_pps": round(acc.get("udp", 0), 1), "tcp_pps": round(acc.get("tcp", 0), 1), "icmp_pps": round(acc.get("icmp", 0), 1),
        "offered_udp_pps": round(off.get("udp", 0), 1),
        "top_source": top["ip"] if top else None, "top_source_pps": round(top["pps"], 1) if top else 0,
        "top_source_share_pct": top["share_pct"] if top else 0,
        "syn_recv_connections": conns["states"].get("SYN_RECV", 0),
        "interface_rx_mbit": ist["rx_mbit"], "interface_tx_mbit": ist["tx_mbit"],
        "source_view": ts.get("source_view"), "_sources": ts["sources"],
    }
