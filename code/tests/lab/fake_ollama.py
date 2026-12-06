#!/usr/bin/env python3
"""Stand-in for an Ollama server, speaking the documented /api/chat wire format. It tests NetAssist's client over real HTTP (connectivity,
request shape, the tool-result round trip). It is NOT a model: its 'decisions' are a few fixed rules, so it says nothing about how well
qwen3:8b chooses tools. scripts/verify_ollama.py tests that against the real model."""
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def decide(messages):
    last_user = next(m["content"] for m in reversed(messages) if m["role"] == "user")
    done = [m for m in messages[messages.index(next(m for m in reversed(messages) if m["role"] == "user")):] if m["role"] == "tool"]
    ip = re.search(r"\d+\.\d+\.\d+\.\d+", last_user)
    t = last_user.lower()
    plan = None
    if "unblock" in t:
        plan = ("unblock_ip", {"ip": ip.group(0)})
    elif "block" in t and ip:
        plan = ("block_ip", {"ip": ip.group(0)})
    elif "limit" in t and "mbps" in t and "remove" not in t:
        plan = ("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": float(re.search(r"(\d+)\s*mbps", t).group(1))})
    elif "remove" in t and "limit" in t:
        plan = ("remove_bandwidth_limit", {"interface": "eth0"})
    elif "bandwidth" in t:
        plan = ("get_bandwidth_config", {"interface": "eth0"})
    elif "firewall" in t:
        plan = ("get_firewall_rules", {"include_counters": True})
    if plan and not done:
        return {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": plan[0], "arguments": plan[1]}}]}
    if done:
        r = json.loads(done[-1]["content"]) if done[-1]["content"].endswith("}") else {}
        return {"role": "assistant", "content": f"{done[-1]['tool_name']} finished with ok={r.get('ok')}."}
    return {"role": "assistant", "content": "I need more details."}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.reply(200, {"models": [{"name": "qwen3:8b"}]})

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req.get("model") != "qwen3:8b":
            return self.reply(404, {"error": f"model '{req.get('model')}' not found"})
        if self.path == "/api/show":
            return self.reply(200, {"capabilities": ["completion", "tools", "thinking"]})
        problems = []
        if not req.get("tools"):
            problems.append("no tools sent")
        if req.get("stream") is not False:
            problems.append("stream must be false")
        if (req.get("options") or {}).get("num_ctx", 0) < 8192:
            problems.append("num_ctx too small")
        if any(m["role"] == "tool" and not m.get("tool_name") for m in req["messages"]):
            problems.append("tool message without tool_name")
        if problems:
            return self.reply(400, {"error": "; ".join(problems)})
        self.reply(200, {"model": req["model"], "done": True, "done_reason": "stop", "message": decide(req["messages"])})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1]) if len(sys.argv) > 1 else 11434), H).serve_forever()
