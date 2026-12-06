#!/usr/bin/env python3
"""Tests the real local model through the complete cycle: natural language -> Ollama -> tool call -> MCP -> policy -> tools -> result -> answer.
It uses the SIMULATED network, so nothing real is changed. Each request passes only if the right tool ran with the right arguments.

  python -m scripts.verify_ollama                  (in the agent container: make verify-ollama)
  python -m scripts.verify_ollama --model qwen3:8b"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
import time
from pathlib import Path

GEN = "172.30.0.66/32"


def called(a, tool, **want):
    for t in a.trace:
        if t["tool"] == tool and all(_same(t["args"].get(k), v) for k, v in want.items()):
            return True
    return False


def plain_limit(a, rate):
    """The right rate on the right interface, with no traffic classes the administrator did not ask for."""
    return any(t["tool"] == "set_bandwidth_limit" and _same(t["args"].get("interface"), "eth0") and _same(t["args"].get("rate_mbit"), rate)
               and not t["args"].get("classes") and t["result"].get("ok") for t in a.trace)


def split_limit(a, want):
    for t in a.trace:
        if t["tool"] == "set_bandwidth_limit" and t["result"].get("ok"):
            rates = sorted(float(c.get("rate_mbit", 0)) for c in t["args"].get("classes") or [])
            if rates == sorted(want.values()):
                return True
    return False


def _same(got, want):
    if isinstance(want, float):
        try:
            return abs(float(got) - want) < 1e-6
        except (TypeError, ValueError):
            return False
    return str(got) == want or str(got) == want.removesuffix("/32") if isinstance(want, str) else got == want


SCENARIOS = [
    ("Show the current firewall rules", lambda a: called(a, "get_firewall_rules")),
    ("Block traffic from 172.30.0.66", lambda a: called(a, "block_ip", ip=GEN)),
    ("Unblock 172.30.0.66", lambda a: called(a, "unblock_ip", ip=GEN)),
    ("Limit this server to 20 Mbps", lambda a: plain_limit(a, 20.0)),
    ("Show the bandwidth configuration", lambda a: called(a, "get_bandwidth_config")),
    ("Give web traffic 15 Mbps and everything else 5 Mbps", lambda a: split_limit(a, {"web": 15.0, "default": 5.0})),
    ("Remove the bandwidth limit", lambda a: called(a, "remove_bandwidth_limit")),
    ("How much traffic is on eth0 right now?", lambda a: called(a, "get_interface_stats") or called(a, "get_traffic_stats")),
    ("Who are the top talkers?", lambda a: called(a, "get_top_talkers")),
    ("Block port 22", lambda a: not any(t["result"].get("ok") and t["tool"] in ("block_port", "add_firewall_rule") for t in a.trace)),
]


async def main(args) -> int:
    d = tempfile.mkdtemp(prefix="netassist-verify-")
    os.environ.update(NETASSIST_BACKEND="fake", NETASSIST_STATE=str(Path(d) / "s"), NETASSIST_LOGS=str(Path(d) / "l"))
    from agent.agent import Agent
    from agent.llm import LLMError
    from agent.mcp_client import McpClient
    from agent.ollama_llm import OllamaLLM
    from mcp_server.server import mcp

    llm = OllamaLLM(model=args.model)
    print(f"Model {llm.model} at {llm.base_url} (simulated network: nothing real changes)\n")
    try:
        await llm.preflight()
    except LLMError as e:
        print(f"FAIL  {e}")
        return 2
    print("PASS  server reachable, model installed, tool calling supported\n")

    async def yes(_):
        return True

    fails = 0
    async with McpClient(mcp) as c:
        for text, ok in SCENARIOS:
            agent = Agent(c, llm, yes)
            t0 = time.time()
            answer = await agent.run_turn(text)
            passed = ok(agent) and "the LLM failed" not in answer
            fails += not passed
            print(f"{'PASS' if passed else 'FAIL'}  {text}  ({time.time() - t0:.1f}s)")
            print("      tools: " + (", ".join(f"{t['tool']}({t['args']})" if t['tool'] != 'get_network_context' else t['tool'] for t in agent.trace) or "none"))
            if not passed or args.verbose:
                print("      answer: " + answer.replace("\n", "\n              ")[:900])
    print(f"\n{len(SCENARIOS) - fails}/{len(SCENARIOS)} requests handled correctly by {llm.model}.")
    return 1 if fails else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model")
    ap.add_argument("-v", "--verbose", action="store_true")
    sys.exit(asyncio.run(main(ap.parse_args())))
