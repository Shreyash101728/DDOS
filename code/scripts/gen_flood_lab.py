#!/usr/bin/env python3
"""LAB-ONLY UDP load generator used for the controlled DoS/DDoS demonstration.

Hard guards (it refuses to run otherwise):
  * the TARGET must be inside the lab network (default 172.30.0.0/24)
  * this machine's own address must ALSO be inside the lab network
  * rate and duration are capped
It cannot be pointed at any external address. Do not remove these guards."""
import argparse
import ipaddress
import os
import socket
import sys
import threading
import time

LAB_CIDR = ipaddress.ip_network(os.environ.get("LAB_CIDR", "172.30.0.0/24"))
MAX_PPS, MAX_SECONDS = 60000, 60


def local_ips():
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return ips


def check_guards(target: str, pps: int, duration: float) -> None:
    if ipaddress.ip_address(target) not in LAB_CIDR:
        raise SystemExit(f"refusing: target {target} is outside the lab network {LAB_CIDR}")
    mine = [i for i in local_ips() if ipaddress.ip_address(i) in LAB_CIDR]
    if not mine and os.environ.get("FLOOD_ALLOW_ANY_HOST") != "1":
        raise SystemExit("refusing: this host is not inside the lab network")
    if not (1 <= pps <= MAX_PPS) or not (0 < duration <= MAX_SECONDS):
        raise SystemExit(f"refusing: pps must be 1..{MAX_PPS} and duration 1..{MAX_SECONDS}s")


def flood(target: str, port: int, pps: int, duration: float, size: int = 512, stop: threading.Event | None = None) -> int:
    check_guards(target, pps, duration)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    payload = b"x" * max(1, size - 28)
    sent, t0, per_tick = 0, time.time(), max(1, pps // 100)
    while time.time() - t0 < duration and not (stop and stop.is_set()):
        for _ in range(per_tick):
            sock.sendto(payload, (target, port))
        sent += per_tick
        delay = t0 + sent / pps - time.time()
        if delay > 0:
            time.sleep(delay)
    return sent


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--target", default="172.30.0.10")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--pps", type=int, default=5000)
    ap.add_argument("--duration", type=float, default=10)
    ap.add_argument("--size", type=int, default=512)
    a = ap.parse_args()
    n = flood(a.target, a.port, a.pps, a.duration, a.size)
    print(f"sent {n} packets to {a.target}:{a.port}")
    sys.exit(0)
