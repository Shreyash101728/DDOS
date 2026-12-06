#!/usr/bin/env python3
"""Tiny lab helper that runs on the CLIENT and TRAFFICGEN containers.
It performs probes (ping/tcp/http/iperf3) FROM that host toward the server when the NetAssist server asks, so validation
reflects what a real client sees. Targets are restricted to the lab network. The trafficgen container additionally exposes
/flood (only if ALLOW_FLOOD=1), which calls the guarded lab generator."""
import ipaddress
import json
import os
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from validation import local_probes  # noqa: E402

LAB = ipaddress.ip_network(os.environ.get("LAB_CIDR", "172.30.0.0/24"))


class R:
    def __init__(self, rc, out, err):
        self.rc, self.stdout, self.stderr = rc, out, err


def runner(binary, args, timeout=10):
    if binary not in ("ping", "iperf3"):
        return R(126, "", "not allowed")
    try:
        p = subprocess.run([binary, *args], capture_output=True, text=True, timeout=timeout)
        return R(p.returncode, p.stdout, p.stderr)
    except Exception as e:  # noqa: BLE001
        return R(1, "", str(e))


def in_lab(host):
    try:
        return ipaddress.ip_address(host) in LAB
    except ValueError:
        return False


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
        try:
            host = q.get("target") or q.get("host") or urllib.parse.urlparse(q.get("url", "")).hostname
            if u.path != "/health" and not in_lab(host):
                return self.send(403, {"ok": False, "error": "target outside lab network"})
            if u.path == "/ping":
                out = local_probes.ping(runner, q["target"], min(int(q.get("count", 3)), 20))
            elif u.path == "/tcp":
                out = local_probes.tcp(q["host"], int(q["port"]))
            elif u.path == "/http":
                out = local_probes.http(q["url"])
            elif u.path == "/iperf":
                out = local_probes.iperf(runner, q["target"], min(int(q.get("duration", 3)), 15), q.get("reverse", "1") == "1",
                                         q.get("udp", "0") == "1", float(q.get("bandwidth", 10)))
            elif u.path == "/flood" and os.environ.get("ALLOW_FLOOD") == "1":
                from scripts.gen_flood_lab import flood
                a = (q["target"], int(q.get("port", 5000)), int(q["pps"]), float(q["duration"]), int(q.get("size", 512)))
                threading.Thread(target=flood, args=a, daemon=True).start()
                out = {"ok": True, "started": True, "pps": a[2], "duration": a[3]}
            elif u.path == "/health":
                out = {"ok": True}
            else:
                return self.send(404, {"ok": False, "error": "unknown path"})
            self.send(200, out)
        except SystemExit as e:
            self.send(403, {"ok": False, "error": str(e)})
        except Exception as e:  # noqa: BLE001
            self.send(500, {"ok": False, "error": str(e)[:200]})

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == "__main__":
    port = int(os.environ.get("NETASSIST_PROBE_PORT", "9000"))
    print(f"probe agent listening on :{port} (lab {LAB})", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
