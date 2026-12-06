"""The complete tool-call cycle through the real agent and real MCP protocol (simulated network), with a scripted Ollama on the wire.
This proves the plumbing and the handling of bad calls. It does not measure how well a real model chooses tools: see scripts/verify_ollama.py."""
import json
import os

import httpx
import pytest

from agent.agent import Agent, check_call
from agent.mcp_client import McpClient
from agent.ollama_llm import OllamaLLM
from tests.conftest import make_rt

GEN = "172.30.0.66"


@pytest.fixture
def env(tmp_path):
    rt = make_rt(tmp_path)
    from mcp_server.server import mcp
    return rt, mcp


def call(name, **args):
    return {"content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}


class Script:
    """Answers /api/chat with a fixed list of messages and records every request."""

    def __init__(self, *messages):
        self.messages, self.requests = list(messages), []

    def __call__(self, req):
        self.requests.append(json.loads(req.content))
        if not self.messages:
            return httpx.Response(200, json={"message": {"content": "Finished."}})
        m = self.messages.pop(0)
        return m if isinstance(m, Exception) and (_ for _ in ()).throw(m) else httpx.Response(200, json={"message": m})


async def turn(env, script, text="request", approve=True, agent=None):
    asked = []

    async def confirm(r):
        asked.append(r)
        return approve
    async with McpClient(env[1]) as c:
        a = agent or Agent(c, OllamaLLM(model="qwen3:8b", base_url="http://ollama.test", transport=httpx.MockTransport(script)), confirm)
        a.mcp = c
        out = await a.run_turn(text)
    return out, a, asked


async def test_complete_cycle_block_ip(env):
    s = Script(call("get_network_context"), call("block_ip", ip=GEN), {"content": "Blocked it."})
    out, a, _ = await turn(env, s, "Block traffic from 172.30.0.66")
    assert [t["tool"] for t in a.trace] == ["get_network_context", "block_ip"]
    assert env[0].backend.sim_ping(GEN)["ok"] is False                                          # the network really changed
    tool_msgs = [m for m in s.requests[-1]["messages"] if m["role"] == "tool"]
    assert [m["tool_name"] for m in tool_msgs] == ["get_network_context", "block_ip"]
    assert json.loads(tool_msgs[-1]["content"])["ok"] is True                                   # the real result went back to the model
    assert len(s.requests[0]["tools"]) == 36 and "confirm_action" not in json.dumps(s.requests[0]["tools"])
    assert "Blocked it." in out and "Tool results (from the server, not the model)" in out and "block_ip: Blocked" in out


async def test_complete_cycle_bandwidth_reports_enforcement(env):
    s = Script(call("set_bandwidth_limit", interface="eth0", rate_mbit=20), {"content": "Done."})
    out, a, _ = await turn(env, s)
    assert a.trace[0]["result"]["enforcement"]["enforced"] and "Verified: kernel has tbf rate 20 Mbit/s" in out


async def test_model_cannot_misreport_a_denial(env):
    s = Script(call("block_port", port=22), {"content": "Port 22 has been blocked successfully!"})
    out, a, _ = await turn(env, s)
    assert a.trace[0]["result"]["policy"]["decision"] == "DENY"
    assert "block_port: Not allowed" in out                                                     # the program's line, whatever the model said


async def test_claim_without_any_tool_is_flagged(env):
    out, a, _ = await turn(env, Script({"content": "I have blocked that address."}))
    assert not a.trace and "no tool ran" in out


async def test_type_slips_are_repaired_and_reach_the_tool(env):
    s = Script(call("set_bandwidth_limit", interface="eth0", rate_mbit="20", dry_run="false"), {"content": "ok"})
    _, a, _ = await turn(env, s)
    assert a.trace[0]["args"] == {"interface": "eth0", "rate_mbit": 20.0, "dry_run": False} and a.trace[0]["result"]["ok"]


async def test_unknown_tool_goes_back_to_the_model(env):
    s = Script(call("block_address", ip=GEN), call("block_ip", ip=GEN), {"content": "ok"})
    _, a, _ = await turn(env, s)
    err = a.trace[0]
    assert err["tool"] == "invalid_call" and "block_ip" in err["result"]["error"]               # suggests the real name
    assert a.trace[1]["tool"] == "block_ip" and a.trace[1]["result"]["ok"]
    assert "nothing_was_executed" in [m for m in s.requests[1]["messages"] if m["role"] == "tool"][0]["content"]


@pytest.mark.parametrize("bad,why", [
    (dict(ip=GEN, force=True), "no parameter force"),
    (dict(address=GEN), "no parameter address"),
    (dict(), "missing the required parameter ip"),
    (dict(ip=GEN, duration_s="soon"), "duration_s"),
])
async def test_invalid_arguments_are_never_executed(env, bad, why):
    s = Script(call("block_ip", **bad), {"content": "sorry"})
    _, a, _ = await turn(env, s)
    assert a.trace[0]["tool"] == "invalid_call" and why in a.trace[0]["result"]["error"]
    assert env[0].backend.sim_ping(GEN)["ok"] is True


async def test_malformed_arguments_are_returned_to_the_model(env):
    s = Script({"content": "", "tool_calls": [{"function": {"name": "block_ip", "arguments": '{"ip": '}}]}, call("block_ip", ip=GEN), {"content": "ok"})
    _, a, _ = await turn(env, s)
    assert "not valid JSON" in a.trace[0]["result"]["error"] and a.trace[1]["result"]["ok"]


async def test_gives_up_after_repeated_invalid_calls(env):
    s = Script(*[call("nope") for _ in range(9)])
    out, a, _ = await turn(env, s)
    assert len(s.requests) == 3 and "invalid tool calls" in out and "never executed" in out


async def test_identical_call_loop_is_stopped(env):
    s = Script(*[call("get_firewall_rules") for _ in range(9)])
    _, a, _ = await turn(env, s)
    assert sum(t["tool"] == "get_firewall_rules" for t in a.trace) == 2 and len(s.requests) < 9


async def test_hidden_confirm_tool_cannot_be_called_by_the_model(env):
    s = Script(call("confirm_action", token="guess"), {"content": "ok"})
    _, a, _ = await turn(env, s)
    assert a.trace[0]["tool"] == "invalid_call" and "unknown tool" in a.trace[0]["result"]["error"]


async def test_model_cannot_self_confirm(env):
    s = Script(call("block_ip", ip="172.30.0.0/24", confirmed=True), {"content": "ok"})
    _, a, _ = await turn(env, s)
    assert a.trace[0]["tool"] == "invalid_call"


async def test_human_confirmation_and_token_never_reach_the_model(env):
    s = Script(call("block_ip", ip="172.30.0.64/28"), {"content": "ok"})
    _, a, asked = await turn(env, s, approve=True)
    assert asked and a.trace[0]["result"].get("user_approved")
    assert "confirmation_token" not in json.dumps(s.requests[-1]["messages"])


async def test_human_decline_changes_nothing(env):
    env[0].services.call("get_firewall_rules")
    s = Script(call("block_ip", ip="172.30.0.64/28"), {"content": "ok"})
    _, a, _ = await turn(env, s, approve=False)
    assert a.trace[0]["result"]["declined_by_user"] and env[0].backend.sim_ping(GEN)["ok"] is True


async def test_ollama_down_before_any_tool(env):
    def h(req):
        raise httpx.ConnectError("refused")
    out, a, _ = await turn(env, h)
    assert "Cannot reach Ollama" in out and "No tool ran, so nothing was changed" in out and a.messages == []


async def test_ollama_dies_after_a_change_and_says_what_ran(env):
    def s(req, state={"n": 0}):
        state["n"] += 1
        if state["n"] == 1:
            return httpx.Response(200, json={"message": call("block_ip", ip=GEN)})
        raise httpx.ConnectError("refused")
    out, a, _ = await turn(env, s)
    assert "Cannot reach Ollama" in out and "had already run" in out and "block_ip: Blocked" in out
    assert a.messages[-1]["role"] == "assistant"


async def test_conversation_continues_across_turns(env):
    s = Script(call("block_ip", ip=GEN), {"content": "Blocked."}, call("unblock_ip", ip=GEN), {"content": "Unblocked."})
    async with McpClient(env[1]) as c:
        async def yes(_):
            return True
        a = Agent(c, OllamaLLM(model="qwen3:8b", base_url="http://ollama.test", transport=httpx.MockTransport(s)), yes)
        await a.run_turn("block")
        out = await a.run_turn("now undo that block")
    assert "Unblocked." in out and env[0].backend.sim_ping(GEN)["ok"] is True
    assert [m["content"] for m in s.requests[-1]["messages"] if m["role"] == "user"] == ["block", "now undo that block"]


async def test_bandwidth_tool_description_does_not_suggest_invented_classes(env):
    """qwen3:8b copied a worked example from this description into a plain 'limit to 20 Mbps' request."""
    async with McpClient(env[1]) as c:
        tool = next(t for t in await c.llm_tools() if t["name"] == "set_bandwidth_limit")
    d = tool["description"]
    assert "leave classes out" in d and "rate_mbit:15" not in d and "web" not in d


def test_verify_script_rejects_a_limit_with_invented_classes():
    from types import SimpleNamespace as NS

    from scripts.verify_ollama import plain_limit, split_limit
    ok = {"ok": True}
    plain = {"tool": "set_bandwidth_limit", "args": {"interface": "eth0", "rate_mbit": 20.0}, "result": ok}
    invented = {"tool": "set_bandwidth_limit", "args": {"interface": "eth0", "rate_mbit": 20, "classes": [{"name": "web", "rate_mbit": 15}, {"name": "default", "rate_mbit": 5}]}, "result": ok}
    assert plain_limit(NS(trace=[plain]), 20.0) and not plain_limit(NS(trace=[invented]), 20.0)
    assert split_limit(NS(trace=[invented]), {"web": 15.0, "default": 5.0}) and not split_limit(NS(trace=[plain]), {"web": 15.0, "default": 5.0})


def test_check_call_accepts_nullable_optional():
    tools = {"t": {"input_schema": {"properties": {"a": {"anyOf": [{"type": "integer"}, {"type": "null"}]}, "b": {"type": "array"}}, "required": []}}}
    assert check_call("t", {"a": None}, tools) == ({}, None)
    assert check_call("t", {"a": "5"}, tools) == ({"a": 5}, None)
    assert check_call("t", {"b": "[1]"}, tools) == ({"b": [1]}, None)
    assert check_call("t", "x", tools)[1]


@pytest.mark.llm
async def test_real_ollama_smoke(env):
    if os.environ.get("OLLAMA_SMOKE") != "1":
        pytest.skip("set OLLAMA_SMOKE=1 with Ollama running")

    async def yes(_):
        return True
    async with McpClient(env[1]) as c:
        a = Agent(c, OllamaLLM(), yes)
        await a.run_turn("Block traffic from 172.30.0.66")
    assert any(t["tool"] == "block_ip" and GEN in t["args"].get("ip", "") and t["result"].get("ok") for t in a.trace)
