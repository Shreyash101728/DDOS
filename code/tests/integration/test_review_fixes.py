"""Regression tests for the 6 November review fixes (simulated kernel, no root)."""
import asyncio

import pytest

from agent.agent import Agent
from agent.mcp_client import McpClient
from agent.mock_llm import MockLLM
from tests.conftest import make_rt

GEN = "172.30.0.66"


def test_check_policy_keeps_other_pending_confirmations(S):
    pending = S.call("block_ip", ip="172.30.0.64/26")                 # a real request waiting for a human
    assert pending["needs_confirmation"]
    chk = S.call("check_policy", tool="block_ip", params={"ip": "10.9.9.0/24"})   # also needs confirmation, but only checks
    assert chk["decision"] == "REQUIRE_CONFIRMATION"
    assert len(S._pending) == 1                                        # the check left nothing behind ...
    assert S.call("confirm_action", token=pending["confirmation_token"])["ok"]    # ... and did not delete the waiting request


def test_restore_keeps_tcp_rate_limits_before_established(S, rt):
    assert S.call("block_ip", ip=GEN)["ok"]
    assert S.call("set_rate_limit", protocol="tcp", rate="50/second", dport=8080, per_source=False)["ok"]

    def layout():
        rules = rt.fw.list_rules()
        est = next(r["num"] for r in rules if r["is_base"] and r["ctstate"] and "ESTABLISHED" in r["ctstate"])
        lim = [r["num"] for r in rules if not r["is_base"] and r["dport"] == 8080]
        return est, lim

    est, lim = layout()
    assert len(lim) == 2 and max(lim) < est                            # RETURN and DROP halves both ahead of ESTABLISHED
    snap = rt.fw.snapshot()
    rt.fw.restore(snap)
    assert rt.fw.snapshot() == snap                                    # identical order after a restore
    est, lim = layout()
    assert max(lim) < est


def test_rate_limit_preview_shows_real_position(S):
    r = S.call("set_rate_limit", protocol="tcp", rate="50/second", dport=8080, dry_run=True)
    assert "ESTABLISHED" in r["preview"]["commands"][0] and "-A" not in r["preview"]["commands"][0].split()[:2]


def test_original_playbook_still_contains_a_single_source_without_blocking(S, fake):
    S.learn_baseline(samples=2, window_s=1)
    fake.add_flow("flood", GEN, "udp", 5000, 60000, 1000)
    r = S.call("run_playbook", name="contain_udp_flood")
    assert r["recovered"] and not r.get("needs_confirmation")


def test_strict_playbook_escalates_only_after_human_approval(S, fake, rt):
    S.learn_baseline(samples=2, window_s=1)
    fake.add_flow("flood", GEN, "udp", 5000, 60000, 1000)
    dry = S.call("run_playbook", name="contain_udp_flood_strict", dry_run=True)
    assert [x["tool"] for x in dry["steps"]] == ["set_rate_limit", "block_ip"]        # a dry run lists every step
    assert dry["steps"][1]["would"] == "REQUIRE_CONFIRMATION"
    r = S.call("run_playbook", name="contain_udp_flood_strict")
    assert r["needs_confirmation"] and not [x for x in rt.fw.agent_rules() if x["target"] == "DROP" and x["src"]]
    assert [e for e in rt.audit.tail(300, "tool_call") if e["tool"] == "block_ip"]      # the escalation is in the audit log
    ok = S.call("confirm_action", token=r["confirmation_token"])
    assert ok["ok"] and ok["confirmed_by_human"]
    assert [x["src"] for x in rt.fw.agent_rules() if x["target"] == "DROP" and x["src"]] == [f"{GEN}/32"]
    assert not S.evaluate_conditions()["conditions"]["high_udp_traffic"]["triggered"]


async def test_agent_confirmation_works_without_a_mounted_secret(tmp_path, monkeypatch):
    """Offline (tests, --fake, make demo): no /run/secrets file, yet a human 'yes' must still apply the change."""
    monkeypatch.setenv("NETASSIST_CONFIRM_SECRET_FILE", str(tmp_path / "does-not-exist"))
    rt = make_rt(tmp_path)
    from mcp_server.server import mcp

    async def yes(_):
        return True
    async with McpClient(mcp) as c:
        await Agent(c, MockLLM(), yes).run_turn("Block 172.30.0.64/26")
    assert rt.services.get_firewall_rules()["assistant_rule_count"] == 1


async def test_real_server_without_secret_refuses(tmp_path, monkeypatch):
    monkeypatch.setenv("NETASSIST_CONFIRM_SECRET_FILE", str(tmp_path / "does-not-exist"))
    rt = make_rt(tmp_path)
    monkeypatch.setattr(rt.backend, "name", "real")
    from fastmcp import Client
    from mcp_server.server import mcp
    async with Client(mcp) as c:
        res = await c.call_tool("confirm_action", {"token": "x", "agent_secret": "anything"})
    assert res.structured_content["error"] == "confirmation authorization unavailable"


async def test_cancelled_turn_keeps_history_valid(tmp_path):
    make_rt(tmp_path)
    from mcp_server.server import mcp

    class Slow:
        name = "slow"

        async def acomplete(self, system, messages, tools):
            await asyncio.sleep(30)

    async def no(_):
        return False
    async with McpClient(mcp) as c:
        a = Agent(c, Slow(), no)
        t = asyncio.ensure_future(a.run_turn("hi"))
        await asyncio.sleep(0.2)
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await t
        assert a.messages == [] and a.cancel_note() == ""


def test_system_prompt_contains_todays_date():
    import datetime
    assert datetime.date.today().strftime("%Y") in Agent.system_prompt() and "no other clock" in Agent.system_prompt()
