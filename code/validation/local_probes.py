"""Probes that run on the machine executing them (server, or a lab client's probe agent).

`runner(binary, args, timeout)` must return an object with .rc/.stdout/.stderr. The server passes
its audited executor; the standalone probe agent passes a plain subprocess runner."""
from __future__ import annotations

import socket
import time
import urllib.request

from .parsers import parse_iperf_json, parse_ping


def ping(runner, target: str, count: int = 3, timeout_s: int = 2) -> dict:
    r = runner("ping", ["-c", str(count), "-W", str(timeout_s), target], timeout=count * (timeout_s + 1) + 5)
    p = parse_ping(r.stdout)
    p["ok"] = p["received"] > 0
    if not p["ok"]:
        p["error"] = (r.stderr or "no reply").strip()[:200]
    return p


def tcp(host: str, port: int, timeout_s: float = 2.0) -> dict:
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return {"ok": True, "connect_ms": round((time.time() - t0) * 1000, 2)}
    except OSError as e:
        return {"ok": False, "error": str(e)[:200]}


def http(url: str, timeout_s: float = 3.0) -> dict:
    t0 = time.time()
    try:
        with urllib.request.urlopen(url, timeout=timeout_s) as resp:
            resp.read(1024)
            return {"ok": True, "status": resp.status, "time_ms": round((time.time() - t0) * 1000, 2)}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "status": 0, "error": str(e)[:200]}


def iperf(runner, target: str, duration_s: int = 3, reverse: bool = True, udp: bool = False,
          bandwidth_mbit: float | None = None) -> dict:
    args = ["-c", target, "-t", str(duration_s), "-J"]
    if reverse:
        args.append("-R")
    if udp:
        args += ["-u", "-b", f"{bandwidth_mbit or 10}M"]
    r = runner("iperf3", args, timeout=duration_s + 15)
    return parse_iperf_json(r.stdout, reverse=reverse, udp=udp)
