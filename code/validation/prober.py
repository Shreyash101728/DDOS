"""Probers run the reachability/performance probes from a given source host toward the server.
RealProber : runs locally, or asks the probe agent (scripts/probe_agent.py) on the source host to run them.
FakeProber : answers from the simulated kernel."""
from __future__ import annotations

import json
import urllib.parse
import urllib.request

from . import local_probes


class FakeProber:
    def __init__(self, backend):
        self.b = backend

    def ping(self, target, source=None, count=3, timeout_s=2):
        if target == self.b.server_ip:
            return self.b.sim_ping(source or self.b.client_ip, count)
        r = self.b._ping(["-c", str(count), target])
        from .parsers import parse_ping
        p = parse_ping(r.stdout); p["ok"] = r.rc == 0
        return p

    def tcp(self, host, port, source=None, timeout_s=2):
        return self.b.sim_tcp(source or self.b.client_ip, port)

    def http(self, url, source=None, timeout_s=3):
        return self.b.sim_http(source or self.b.client_ip)

    def iperf(self, target, source=None, duration_s=3, reverse=True, udp=False, bandwidth_mbit=None):
        return self.b.sim_iperf(source or self.b.client_ip, duration_s, reverse)


class RealProber:
    def __init__(self, backend, probe_port=9000):
        self.b = backend
        self.port = probe_port

    def _local_ips(self):
        return {i["ipv4"] for i in self.b.interfaces() if i["ipv4"]} | {"127.0.0.1"}

    def _remote(self, source):
        return None if source in (None, "local") or source in self._local_ips() else f"http://{source}:{self.port}"

    def _call(self, base, path, params, timeout):
        url = f"{base}{path}?{urllib.parse.urlencode(params)}"
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                return json.loads(r.read().decode())
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "agent_unreachable": True, "error": f"probe agent at {base} unreachable: {str(e)[:120]}"}

    def ping(self, target, source=None, count=3, timeout_s=2):
        base = self._remote(source)
        if base:
            return self._call(base, "/ping", {"target": target, "count": count}, count * (timeout_s + 1) + 5)
        return local_probes.ping(self.b.run, target, count, timeout_s)

    def tcp(self, host, port, source=None, timeout_s=2):
        base = self._remote(source)
        if base:
            return self._call(base, "/tcp", {"host": host, "port": port}, timeout_s + 4)
        return local_probes.tcp(host, port, timeout_s)

    def http(self, url, source=None, timeout_s=3):
        base = self._remote(source)
        if base:
            return self._call(base, "/http", {"url": url}, timeout_s + 4)
        return local_probes.http(url, timeout_s)

    def iperf(self, target, source=None, duration_s=3, reverse=True, udp=False, bandwidth_mbit=None):
        base = self._remote(source)
        if base:
            return self._call(base, "/iperf", {"target": target, "duration": duration_s, "reverse": int(reverse),
                                               "udp": int(udp), "bandwidth": bandwidth_mbit or 10}, duration_s + 20)
        return local_probes.iperf(self.b.run, target, duration_s, reverse, udp, bandwidth_mbit)
