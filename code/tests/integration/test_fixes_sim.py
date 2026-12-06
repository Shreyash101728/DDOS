"""Regression tests for the bugs fixed in this revision, on the simulated kernel. tests/integration/test_lab_e2e.py repeats the important ones on a real kernel."""
import time

import pytest

from agent.llm import AnthropicLLM, LLMError
from agent.mock_llm import plan
from agent.mcp_client import McpClient
from agent.providers import create_llm, load_dotenv, resolve_provider
from agent.render import render_result
from core.backend import BackendError, CommandResult, FakeBackend
from core.config import ROOT, Settings
from core.runtime import Runtime
from traffic_control.tc_wrapper import parse_tc_rate
from tests.conftest import make_rt

GEN, CLIENT = "172.30.0.66", "172.30.0.20"


def agent_rules(S):
    return [r for r in S.call("get_firewall_rules", include_counters=True)["rules"] if not r["base"]]


def restart(rt):
    """What a container restart does: new namespace (empty kernel state); the bind-mounted state/ survives."""
    return Runtime(settings=rt.settings, backend=FakeBackend())


# ----------------------------------------------------------------------------- bandwidth: saved state vs kernel
def test_restart_does_not_report_a_vanished_limit_as_active(rt):
    assert rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)["ok"]
    new = restart(rt)
    r = new.services.call("get_bandwidth_config", interface="eth0")
    assert r["root_qdisc"] == "noqueue" and not r["ours"] and not r["enforced"] and r["configured"] is None
    assert r["lost_at_startup"]["rate_mbit"] == 20
    text = render_result("get_bandwidth_config", r)
    assert "Managed by NetAssist: No" in text and "not enforced" in text


def test_restart_marks_ledger_entries_lost_and_they_cannot_be_rolled_back(rt):
    S = rt.services
    c1 = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)["change_id"]
    c2 = S.call("block_ip", ip=GEN)["change_id"]
    new = restart(rt)
    assert new.ledger.get(c1)["status"] == "lost" and new.ledger.get(c2)["status"] == "lost"
    assert {x["change_id"] for x in new.reconciled["lost_changes"]} == {c1, c2}
    assert new.services.call("rollback_change")["error"] == "nothing to roll back"
    assert new.services.call("get_network_context")["lost_at_startup"]
    new2 = new.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=30)
    assert new2["ok"] and new.backend.tc["eth0"]["rate"] == 30                                  # and the limit can be set again


def test_rule_removed_behind_our_back_is_noticed_at_startup(rt):
    c = rt.services.call("block_ip", ip=GEN)["change_id"]
    rt.fw.delete_tag(f"netassist:{c}")
    new = Runtime(settings=rt.settings, backend=rt.backend)                                     # same kernel, chain still there
    assert not new.reconciled["namespace_is_new"] and new.ledger.get(c)["status"] == "lost"


def test_qdisc_deleted_behind_our_back_shows_drift_immediately(rt):
    S, b = rt.services, rt.backend
    assert S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)["ok"]
    b.tc.pop("eth0")
    r = S.call("get_bandwidth_config", interface="eth0")
    assert not r["enforced"] and not r["ours"] and "kernel root qdisc is noqueue" in r["drift"]
    assert "WARNING" in render_result("get_bandwidth_config", r)


def test_wrong_rate_in_kernel_is_drift(rt):
    assert rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)["ok"]
    rt.backend.tc["eth0"]["rate"] = 50.0
    assert "50 Mbit/s" in rt.services.call("get_bandwidth_config", interface="eth0")["drift"]


def test_tc_that_silently_does_nothing_is_not_success(rt, monkeypatch):
    """Exit code 0 is not proof: the qdisc is read back from the kernel."""
    orig = rt.backend.run

    def run(binary, args, timeout=10, stdin=None):
        if binary == "tc" and args[:2] == ["qdisc", "add"]:
            return CommandResult(0)
        return orig(binary, args, timeout, stdin)
    monkeypatch.setattr(rt.backend, "run", run)
    r = rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    assert not r["ok"] and "not in the kernel" in r["error"] and not rt.tc.state()


def test_success_requires_traffic_through_the_qdisc(rt, monkeypatch):
    real = rt.backend.sim_iperf
    monkeypatch.setattr(rt.backend, "sim_iperf", lambda s, d=3, reverse=True: {"ok": True, "mbit": 19.0, "retransmits": 0})   # traffic that bypasses the qdisc
    r = rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    assert not r["ok"] and r["rolled_back"] and "eth0" not in rt.backend.tc
    assert any(c["type"] == "qdisc_traffic" and not c["passed"] for c in r["validation"]["checks"])
    assert real


def test_enforcement_block_on_success(rt):
    r = rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    e = r["enforcement"]
    assert e["enforced"] and e["configured_mbit"] == 20 and e["kernel"] == "tbf rate 20 Mbit/s" and 16 <= e["measured_mbit"] <= 24 and e["measured_before_mbit"] > 100


def test_rate_outside_tolerance_rolls_back(rt, monkeypatch):
    monkeypatch.setattr(rt.backend, "egress_cap_mbit", lambda iface: 100.0)
    r = rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    assert not r["ok"] and r["rolled_back"] and "eth0" not in rt.backend.tc and r["rollback"]["state_verified_identical"]


def test_rollback_compares_the_kernel_too(rt):
    S = rt.services
    assert S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)["ok"]
    pre = rt.tx.pre_state()
    assert pre["tc_kernel"]["eth0"] == {"kind": "tbf", "rate_mbit": 20.0}
    rt.backend.tc["eth0"]["rate"] = 77.0
    assert rt.tx.pre_state() != pre


def test_remove_limit_verified_and_undoable(rt):
    S = rt.services
    assert S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)["ok"]
    r = S.call("remove_bandwidth_limit", interface="eth0")
    assert r["ok"] and "eth0" not in rt.backend.tc
    assert any(c["name"] == "throughput_after_removal" for c in r["validation"]["checks"])
    assert S.call("rollback_change")["ok"] and rt.backend.tc["eth0"]["rate"] == 20


def test_slow_path_does_not_fail_a_correct_limit(rt, monkeypatch):
    """A limit above what the path can carry: nothing can reach the lower bound, but the limit is still in place."""
    monkeypatch.setattr(rt.backend, "link_mbit", 100.0)
    r = rt.services.call("set_bandwidth_limit", interface="eth0", rate_mbit=500)
    assert r["ok"] and any("below the limit" in c["threshold"] for c in r["validation"]["checks"])


@pytest.mark.parametrize("tok,val", [("20Mbit", 20.0), ("500Kbit", 0.5), ("2Gbit", 2000.0), ("1500bit", 0.0015), ("junk", None), (None, None)])
def test_rate_parser(tok, val):
    assert parse_tc_rate(tok) == val


# ----------------------------------------------------------------------------- namespace and state isolation
def test_change_refused_in_the_wrong_namespace(rt):
    rt.settings.server_ip = "10.9.9.9"
    r = rt.services.call("block_ip", ip=GEN)
    assert not r["ok"] and "wrong network namespace" in r["error"] and not rt.fw.agent_rules()
    assert rt.services.call("get_network_context")["target_problem"]


def test_dry_run_allowed_anywhere_because_it_changes_nothing(rt):
    rt.settings.server_ip = "10.9.9.9"
    assert rt.services.call("block_ip", ip=GEN, dry_run=True)["dry_run"]


def test_simulation_never_shares_files_with_the_real_server(monkeypatch):
    monkeypatch.delenv("NETASSIST_STATE", raising=False)
    monkeypatch.delenv("NETASSIST_LOGS", raising=False)
    monkeypatch.setenv("NETASSIST_BACKEND", "fake")
    s = Settings.from_env()
    assert s.state_dir == ROOT / "state" / "fake" and s.log_dir == ROOT / "logs" / "fake"
    monkeypatch.setenv("NETASSIST_BACKEND", "real")
    assert Settings.from_env().state_dir == ROOT / "state"
    monkeypatch.setenv("NETASSIST_STATE", "/x")
    monkeypatch.setenv("NETASSIST_BACKEND", "fake")
    assert str(Settings.from_env().state_dir) == "/x"


# ----------------------------------------------------------------------------- firewall
def test_unblock_removes_the_rule_and_checks_reachability(rt):
    S = rt.services
    c = S.call("block_ip", ip=GEN)["change_id"]
    assert not rt.backend.sim_ping(GEN)["ok"]
    r = S.call("unblock_ip", ip=GEN)
    assert r["ok"] and not agent_rules(S) and rt.backend.sim_ping(GEN)["ok"]
    assert any(x["type"] == "reachable" and x["passed"] for x in r["validation"]["checks"])
    assert rt.ledger.get(c)["status"] == "removed"


def test_unblock_can_be_undone(rt):
    S = rt.services
    c = S.call("block_ip", ip=GEN)["change_id"]
    S.call("unblock_ip", ip=GEN)
    assert S.call("rollback_change")["ok"]
    assert not rt.backend.sim_ping(GEN)["ok"] and rt.ledger.get(c)["status"] == "active"


def test_unblock_when_not_blocked_is_a_noop(rt):
    r = rt.services.call("unblock_ip", ip=GEN)
    assert r["ok"] and r["noop"] and "not blocked" in r["message"]


def test_unblock_inside_a_wider_block_explains(rt):
    S = rt.services
    assert S.call("confirm_action", token=S.call("block_ip", ip="172.30.0.64/28")["confirmation_token"])["ok"]
    r = S.call("unblock_ip", ip=GEN)
    assert not r["ok"] and "wider rule for 172.30.0.64/28" in r["error"] and len(agent_rules(S)) == 1


def test_allow_after_block_needs_a_human_then_leaves_no_contradiction(rt):
    S = rt.services
    c = S.call("block_ip", ip=GEN)["change_id"]
    r = S.call("allow_ip", ip=GEN)
    assert r["needs_confirmation"] and "conflict" in r["policy"]["reason"]                      # the policy decision is unchanged
    r = S.call("confirm_action", token=r["confirmation_token"])
    assert r["ok"]
    rules = agent_rules(S)
    assert [x["target"] for x in rules] == ["ACCEPT"] and rt.ledger.get(c)["status"] == "removed"


def test_undo_of_allow_brings_the_block_back(rt):
    S = rt.services
    S.call("block_ip", ip=GEN)
    r = S.call("allow_ip", ip=GEN)
    S.call("confirm_action", token=r["confirmation_token"])
    assert S.call("rollback_change")["ok"]
    assert [x["target"] for x in agent_rules(S)] == ["DROP"] and not rt.backend.sim_ping(GEN)["ok"]


def test_block_after_allow_replaces_it(rt):
    S = rt.services
    S.call("allow_ip", ip=GEN)
    r = S.call("block_ip", ip=GEN)
    assert r["needs_confirmation"]
    assert S.call("confirm_action", token=r["confirmation_token"])["ok"]
    assert [x["target"] for x in agent_rules(S)] == ["DROP"] and not rt.backend.sim_ping(GEN)["ok"]


def test_block_goes_ahead_of_a_global_rate_limit(rt):
    """A global limit has an ACCEPT half: a block placed after it would let the blocked source through."""
    S = rt.services
    assert S.call("set_rate_limit", protocol="udp", dport=5000, rate="500/second", per_source=False)["ok"]
    assert S.call("block_ip", ip=GEN)["ok"]
    rules = agent_rules(S)
    assert rules[0]["target"] == "DROP" and rules[0]["src"] == f"{GEN}/32"


def test_block_stays_below_the_allow_list(rt):
    S = rt.services
    assert S.call("allow_ip", ip=CLIENT)["ok"]
    assert S.call("block_ip", ip=GEN)["ok"]
    assert [x["target"] for x in agent_rules(S)] == ["ACCEPT", "DROP"]


def test_duplicate_block_is_a_noop_for_every_spelling(rt):
    S = rt.services
    assert S.call("block_ip", ip=GEN)["ok"]
    assert S.call("block_ip", ip=f"{GEN}/32")["noop"] and S.call("add_firewall_rule", action="DROP", src=GEN)["noop"]
    assert len(agent_rules(S)) == 1


def test_chain_layout_keeps_protected_first_and_blocks_above_established(rt):
    S = rt.services
    assert S.call("allow_ip", ip=CLIENT)["ok"]
    assert S.call("set_rate_limit", protocol="udp", dport=5000, rate="500/second", per_source=True)["ok"]
    assert S.call("block_ip", ip=GEN)["ok"]
    assert S.call("block_port", port=23)["ok"]
    r = S.call("get_firewall_rules")["rules"]
    kinds = ["est" if x.get("ctstate") else "base" if x["base"] else x["target"] + (":limit" if x.get("per_source_above_pps") else "") for x in r]
    assert kinds == ["base"] * 5 + ["ACCEPT", "DROP", "est", "est", "DROP", "DROP:limit"]


def test_block_spec_targets_flows_opened_by_the_source(rt):
    rt.services.call("block_ip", ip=GEN)
    assert any(f"-s {GEN}/32 -m conntrack --ctdir ORIGINAL" in c for c in rt.backend.log)


def test_snapshot_restore_keeps_the_layout(rt):
    S = rt.services
    S.call("allow_ip", ip=CLIENT)
    S.call("block_ip", ip=GEN)
    S.call("set_rate_limit", protocol="udp", dport=5000, rate="500/second")
    S.call("block_port", port=23)
    snap = rt.fw.snapshot()
    order = [x["tag"] for x in S.call("get_firewall_rules")["rules"]]
    rt.fw.restore([])
    assert not agent_rules(S)
    rt.fw.restore(snap)
    assert rt.fw.snapshot() == snap and [x["tag"] for x in S.call("get_firewall_rules")["rules"]] == order


def test_reading_rules_survives_a_missing_chain(rt):
    rt.backend.chains.pop("NETASSIST")
    r = rt.services.call("get_firewall_rules", include_counters=True)
    assert r["ok"] and r["rules"] == []
    assert rt.services.call("get_traffic_stats")["ok"]
    assert rt.services.call("block_ip", ip=GEN)["ok"]                                            # and the chain comes back


def test_probe_from_a_blocked_source_is_explained(rt):
    S = rt.services
    S.call("block_ip", ip=GEN)
    r = S.call("ping_host", host="172.30.0.10", source=GEN)
    assert "blocked by the firewall" in r["firewall_note"]
    assert "firewall_note" not in S.call("ping_host", host="172.30.0.10", source=CLIENT)


# ----------------------------------------------------------------------------- monitoring
def test_monitoring_under_flood_separates_offered_accepted_dropped(rt):
    S, b = rt.services, rt.backend
    b.add_flow("flood", GEN, "udp", 5000, 30000)
    t = S.call("get_traffic_stats")
    assert t["offered"]["pps"] > 30000 and t["accepted"]["pps"] > 30000 and not t["idle"] and "egress" in t
    S.call("block_ip", ip=GEN)
    t = S.call("get_traffic_stats")
    assert t["offered"]["pps"] > 30000 and t["accepted"]["pps"] < 100 and t["dropped_pps"] > 29000
    assert t["sources"][0]["ip"] == GEN and t["sources"][0]["blocked"]
    assert S.call("get_top_talkers")["top_sources"][0]["blocked"]
    assert "[blocked]" in render_result("get_traffic_stats", t)


def test_zero_traffic_is_called_out(rt):
    rt.backend.flows.clear()
    t = rt.services.call("get_traffic_stats")
    assert t["idle"] and "no traffic arrived" in t["note"]
    assert "No traffic arrived" in render_result("get_traffic_stats", t)


def test_snmp_udp_counts_closed_port_datagrams(monkeypatch):
    """A flood to a closed port passed the firewall; InDatagrams alone reads 0 and hides it from the detector."""
    from core import backend as B
    b = B.RealBackend()
    snap = [{"Udp": {"InDatagrams": 0, "NoPorts": 0, "InErrors": 0}, "Tcp": {"InSegs": 0}, "Icmp": {"InMsgs": 0}},
            {"Udp": {"InDatagrams": 10, "NoPorts": 900, "InErrors": 90}, "Tcp": {"InSegs": 0}, "Icmp": {"InMsgs": 0}}]
    dev = [{"rx_packets": 0, "rx_bytes": 0}, {"rx_packets": 1000, "rx_bytes": 512000}]
    monkeypatch.setattr(b, "_snmp", lambda: snap.pop(0))
    monkeypatch.setattr(b, "_proc_dev", lambda i: dev.pop(0))
    monkeypatch.setattr(b, "interfaces", lambda: [{"name": "eth0", "ipv4": "172.30.0.10"}])

    def capture(i, w, o):
        time.sleep(0.05)
        return 1000, {GEN: 1000}, {5000: 1000}, {"udp": 1000}
    monkeypatch.setattr(b, "_capture", capture)
    t = b.sample_traffic("eth0", 0.05)
    assert t["accepted"]["by_proto"]["udp"] == pytest.approx(1000 / t["elapsed_s"], rel=0.2)
    assert t["sources"][0]["share_pct"] == 100.0 and t["capture_ratio"] == 1.0


# ----------------------------------------------------------------------------- mock interpreter and renderer
@pytest.mark.parametrize("text,tool", [
    ("Show bandwidth configuration", "get_bandwidth_config"),
    ("Show rate limits", "get_rate_limits"),
    ("Show active connections", "get_active_connections"),
    ("List backups", "list_backups"),
    ("Show the audit log", "get_audit_log"),
    ("what did you change today", "get_audit_log"),
    ("List playbooks", "list_playbooks"),
    ("Show network status", "get_network_context"),
    ("Who are the top 5 talkers?", "get_top_talkers"),
    ("Show interface stats", "get_interface_stats"),
    ("Ping 172.30.0.20", "ping_host"),
    ("Is port 80 open on 172.30.0.10?", "check_port"),
    ("Run a throughput test", "iperf_test"),
    ("What is blocked?", "get_firewall_rules"),
    ("Show firewall rules", "get_firewall_rules"),
    ("Unblock 172.30.0.66", "unblock_ip"),
    ("Remove the block on 172.30.0.66", "unblock_ip"),
    ("Remove rate limit chg_20261105_0001", "remove_rate_limit"),
    ("Create a backup", "create_backup"),
    ("Block traffic from 172.30.0.66", "block_ip"),
    ("Limit this server to 20 Mbps", "set_bandwidth_limit"),
    ("Remove the bandwidth limit", "remove_bandwidth_limit"),
])
def test_mock_recognizes(text, tool):
    assert plan(text)[-1][0] == tool


def test_demo_reports_mitigation_while_the_flood_is_running():
    from scripts.ddos_demo import under_load
    rows = [{"offered_pps": 59948, "accepted_udp_pps": 501, "dropped_pps": 60024}, {"offered_pps": 59870, "accepted_udp_pps": 502, "dropped_pps": 60111},
            {"offered_pps": 1165, "accepted_udp_pps": 11, "dropped_pps": 1732}]          # real samples: the flood ended before the last one
    assert under_load(rows)["dropped_pps"] == 60024


def test_listing_backups_never_creates_one():
    assert all(t != "create_backup" for t, _ in plan("list backups"))


READ_ONLY = {"get_firewall_rules": {"include_counters": True}, "get_bandwidth_config": {"interface": "eth0"}, "get_rate_limits": {},
             "get_interface_stats": {}, "get_traffic_stats": {}, "get_active_connections": {}, "get_top_talkers": {}, "ping_host": {"host": "172.30.0.10"},
             "iperf_test": {"target": "172.30.0.10"}, "check_port": {"host": "172.30.0.10", "port": 80}, "run_validation_suite": {}, "get_network_context": {},
             "check_policy": {"tool": "block_ip", "params": {"ip": GEN}}, "list_backups": {}, "get_audit_log": {}, "list_playbooks": {}, "detect_anomaly": {}}


@pytest.mark.parametrize("tool,args", READ_ONLY.items())
def test_every_read_only_tool_renders_real_information(rt, tool, args):
    r = rt.services.call(tool, **args)
    assert r["ok"] is True or tool == "iperf_test"
    text = render_result(tool, r)
    assert text and text != "OK." and "Failed" not in text


def test_failures_render_as_failures(rt):
    assert "did not answer" in render_result("ping_host", {"ok": False, "host": "x", "source": "y", "loss_pct": 100.0})
    assert "not reachable" in render_result("check_port", {"ok": False, "host": "x", "port": 1, "connect": "no"}) 
    assert render_result("check_port", {"ok": False, "host": "x", "port": 1, "error": "refused"}).startswith("Failed")


# ----------------------------------------------------------------------------- provider selection
def test_default_provider_is_ollama(monkeypatch):
    monkeypatch.delenv("NETASSIST_LLM_PROVIDER", raising=False)
    assert resolve_provider() == "ollama" and create_llm().name.startswith("ollama/")


def test_default_model_ignores_the_claude_model_variable(monkeypatch):
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    monkeypatch.setenv("NETASSIST_MODEL", "claude-sonnet-4-6")          # present in existing .env files
    assert create_llm("ollama").model == "qwen3:8b"


def test_provider_from_env_flag_and_model(monkeypatch):
    monkeypatch.setenv("NETASSIST_LLM_PROVIDER", "mock")
    assert create_llm().name == "mock-offline"
    assert create_llm("ollama", "other:1b").model == "other:1b"          # the flag wins
    monkeypatch.setenv("NETASSIST_LLM_PROVIDER", "gpt5")
    with pytest.raises(LLMError, match="Unknown LLM provider"):
        create_llm()


@pytest.mark.parametrize("key", ["", "sk-ant-...", "sk-ant-...your-key"])
def test_placeholder_anthropic_key_is_refused_clearly(monkeypatch, key):
    monkeypatch.setenv("ANTHROPIC_API_KEY", key)
    with pytest.raises(LLMError, match="placeholder"):
        AnthropicLLM()


def test_anthropic_still_available_with_a_real_key(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-real-looking")
    assert create_llm("anthropic").name.startswith("claude")


def test_dotenv_does_not_override_the_environment(tmp_path, monkeypatch):
    f = tmp_path / ".env"
    f.write_text("# c\nNA_A=1\nNA_B='2'\nbad line\n")
    monkeypatch.setenv("NA_B", "keep")
    monkeypatch.delenv("NA_A", raising=False)
    load_dotenv(f)
    import os
    assert os.environ["NA_A"] == "1" and os.environ["NA_B"] == "keep"
    os.environ.pop("NA_A")


def test_no_api_key_in_the_project():
    import re
    for p in list(ROOT.glob("*.example")) + list((ROOT / "agent").glob("*.py")) + list((ROOT / "docker").glob("*")):
        if p.is_file():
            assert not re.search(r"sk-ant-[A-Za-z0-9]{10,}", p.read_text())
