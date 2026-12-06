
"""Deterministic offline 'LLM': maps common administrator phrasings to tool calls and writes a plain summary.
Used for tests, demos without an API key, and to exercise the agent loop. The real assistant uses agent.llm.AnthropicLLM.
"""
from __future__ import annotations

import json
import re

from .render import render_result

IP = r"(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)"


def _last_user_text(messages):
    for i in range(len(messages) - 1, -1, -1):
        m = messages[i]
        if m["role"] == "user" and isinstance(m["content"], str):
            return i, m["content"]
    return -1, ""


def _results_since(messages, idx):
    calls, out = {}, []
    for m in messages[idx + 1:]:
        if m["role"] == "assistant":
            for b in m["content"]:
                if b["type"] == "tool_use":
                    calls[b["id"]] = (b["name"], b["input"])
        else:
            for b in m["content"]:
                if b.get("type") == "tool_result":
                    name, inp = calls[b["tool_use_id"]]
                    try:
                        out.append((name, inp, json.loads(b["content"])))
                    except json.JSONDecodeError:
                        out.append((name, inp, {"ok": False, "error": b["content"]}))
    return out


def plan(text: str) -> list[tuple[str, dict]] | str:
    t = text.lower()
    ip = re.search(IP, t)
    port = re.search(r"port\s+(\d{1,5})", t)
    proto = next((p for p in ("udp", "tcp", "icmp") if p in t), None)

    if re.search(r"\b(undo|roll ?back|revert)\b", t):
        return [("rollback_change", {})]

    change = re.search(r"chg_\w+", t)
    if re.search(r"\bunblock\b|\b(remove|lift|delete|clear)\b.*\bblock\b", t) and ip:
        return [("unblock_ip", {"ip": ip.group(1)})]

    if re.search(r"(remove|clear|delete|lift|disable).*rate.?limit", t):
        return [("remove_rate_limit", {"limit_id": change.group(0)})] if change else [("get_rate_limits", {})]

    # Read-only questions come before the mutating patterns, so that 'list backups' can never create one.
    if re.search(r"\b(show|list|inspect|display|get|what|which)\b.*\bbackups?\b|\bbackups?\b.*\b(exist|available)\b", t):
        return [("list_backups", {})]
    if re.search(r"\b(show|list|inspect|display|get|what|which)\b.*\brate.?limits?\b", t):
        return [("get_rate_limits", {})]
    if re.search(r"\b(show|list|inspect|display|get|how many|what|which)\b.*\b(connections?|sessions?)\b", t) and "limit" not in t:
        return [("get_active_connections", {})]
    if re.search(r"\b(show|list|inspect|display|get|what)\b.*\b(audit|log|history)\b|what did you change", t):
        return [("get_audit_log", {"n": 10})]
    if re.search(r"\b(show|list|inspect|display|get|what|which)\b.*\bplaybooks?\b", t):
        return [("list_playbooks", {})]
    if re.search(r"\b(show|inspect|display|get|what)\b.*\b(network context|context|network state|current state|status)\b", t):
        return [("get_network_context", {})]
    if re.search(r"top\s*(\d+\s*)?talkers|top sources", t):
        return [("get_top_talkers", {})]
    if re.search(r"\b(interface|nic)\b.*\bstat|\bstat.*\b(interface|eth0)\b", t):
        return [("get_interface_stats", {})]
    if re.search(r"\bping\b", t) and ip:
        return [("ping_host", {"host": ip.group(1).split("/")[0]})]
    if port and ip and re.search(r"\b(check|open|reachable|listening|test)\b", t):
        return [("check_port", {"host": ip.group(1).split("/")[0], "port": int(port.group(1))})]
    if re.search(r"\biperf\b|throughput|speed test", t):
        return [("iperf_test", {"target": ip.group(1).split("/")[0] if ip else "172.30.0.10"})]
    if re.search(r"\b(is|are|what|which|who|show|list)\b.*\bblocked\b", t):
        return [("get_firewall_rules", {"include_counters": True})]

    if re.search(r"\bprotect\b", t) and re.search(r"strict|escalat|block the (flood )?source", t):
        return [("get_network_context", {}), ("run_playbook", {"name": "contain_udp_flood_strict"})]
    if re.search(r"\bprotect\b", t):
        return [("get_network_context", {}), ("run_playbook", {"name": "contain_udp_flood"})]

    if re.search(r"\b(why|investigat|unusual|suspicious|what.?s happening)\b", t):
        return [
            ("get_interface_stats", {}),
            ("get_traffic_stats", {}),
            ("get_top_talkers", {}),
            ("detect_anomaly", {})
        ]

    if re.search(r"(remove|clear|delete|lift|disable).*(bandwidth|mbps|limit)", t) and not re.search(r"rate limit", t):
        return [("remove_bandwidth_limit", {"interface": "eth0"})]

    # Show the current bandwidth configuration (read-only).
    if re.search(r"\b(show|list|inspect|display|get|what)\b.*\b(bandwidth|traffic control|tc)\b", t):
        return [("get_bandwidth_config", {"interface": "eth0"})]

    m = re.search(r"(\d+(?:\.\d+)?)\s*(?:mbps|mbit|mb/s)", t)
    if m and re.search(r"limit|cap\b|throttle|bandwidth|give|allocate|reserve|guarantee", t):
        web = re.search(r"web.*?(\d+(?:\.\d+)?)\s*(?:mbps|mbit).*?(?:else|other|rest).*?(\d+(?:\.\d+)?)", t)

        if web:
            w, d = float(web.group(1)), float(web.group(2))
            return [
                ("get_bandwidth_config", {"interface": "eth0"}),
                ("set_bandwidth_limit", {
                    "interface": "eth0",
                    "rate_mbit": w + d,
                    "classes": [
                        {
                            "name": "web",
                            "rate_mbit": w,
                            "match": {"protocol": "tcp", "dport": 80}
                        },
                        {
                            "name": "default",
                            "rate_mbit": d
                        }
                    ]
                })
            ]

        return [
            ("get_bandwidth_config", {"interface": "eth0"}),
            ("set_bandwidth_limit", {
                "interface": "eth0",
                "rate_mbit": float(m.group(1))
            })
        ]

    m = re.search(
        r"(\d+)\s*(?:packets?(?:\s*(?:/|per)\s*(?:s|sec|second))?|pps|/s\b|per second)",
        t
    )

    if m and re.search(r"limit|rate", t):
        params = {
            "protocol": proto or "udp",
            "rate": f"{m.group(1)}/second",
            "per_source": "per source" in t or "each source" in t or "suspicious" in t
        }

        if port:
            params["dport"] = int(port.group(1))

        return [("set_rate_limit", params)]

    if re.search(r"\bblock\b", t) and port:
        return [("block_port", {"port": int(port.group(1)), "protocol": proto or "tcp"})]

    if re.search(r"\ballow\b", t) and port:
        return [("allow_port", {"port": int(port.group(1)), "protocol": proto or "tcp"})]

    if re.search(r"\bblock\b|\bdrop\b|\bban\b", t) and ip:
        return [("get_network_context", {}), ("block_ip", {"ip": ip.group(1)})]

    if re.search(r"\ballow\b|\bwhitelist\b|\ballow-list", t) and ip:
        return [("allow_ip", {"ip": ip.group(1)})]

    if re.search(r"(show|list|inspect|display|what).*(rule|firewall)", t):
        return [("get_firewall_rules", {"include_counters": True})]

    if re.search(r"traffic|utili[sz]ation|bandwidth now|stats|top talkers", t):
        return [("get_interface_stats", {}), ("get_traffic_stats", {})]

    if re.search(r"validate|reachable|connectivity|health|still work", t):
        return [("run_validation_suite", {"profile": "web_server"})]

    if re.search(r"back ?up|snapshot", t):
        return [("create_backup", {"label": "manual"})]

    return (
        "I can block/unblock/allow IPs and ports, limit bandwidth, rate-limit traffic, "
        "show rules, traffic, connections, backups and the audit log, investigate anomalies, run validation, roll back "
        "changes, and run the DDoS-containment playbook. Try: "
        "'Block traffic from 172.30.0.66' or 'Limit this server to 20 Mbps'."
    )


class MockLLM:
    name = "mock-offline"

    async def preflight(self):
        """Offline: nothing to check."""

    async def acomplete(self, system, messages, tools):
        idx, text = _last_user_text(messages)
        res = _results_since(messages, idx)
        p = plan(text)

        if isinstance(p, str):
            return [{"type": "text", "text": p}]

        if len(res) < len(p):
            tool, params = p[len(res)]
            return [{
                "type": "tool_use",
                "id": f"mock_{len(messages)}_{len(res)}",
                "name": tool,
                "input": params
            }]

        lines = [
            render_result(n, r)
            for n, _, r in res
            if n not in ("get_network_context", "get_bandwidth_config")
            or len(res) == 1
            or not r.get("ok")
        ]

        return [{"type": "text", "text": "\n".join(lines) or "Done."}]
