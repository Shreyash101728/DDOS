"""Integration tests of the full pipeline (policy -> snapshot -> apply -> validate -> commit/rollback) on the simulated kernel.
IDs refer to the test matrix in the project documentation."""
import json
import time

import pytest
import yaml

from tests.conftest import make_rt

SRV, CLIENT, GEN = "172.30.0.10", "172.30.0.20", "172.30.0.66"


def agent_rules(S):
    return [r for r in S.get_firewall_rules()["rules"] if not r["base"]]


def mutating(log):
    """Commands that change the system (reads like 'iptables -S' do not count)."""
    out = []
    for c in log:
        t = c.split()
        if t[0] == "iptables" and any(x in t for x in ("-A", "-I", "-D", "-F", "-X")):
            out.append(c)
        elif t[0] == "tc" and any(x in t for x in ("add", "del", "change", "replace")):
            out.append(c)
    return out


def fw_state(rt):
    return rt.tx.pre_state()


# ----------------------------------------------------------------------------- firewall
def test_FW01_valid_block(S, rt):
    r = S.call("block_ip", ip=GEN)
    assert r["ok"] and r["policy"]["decision"] == "ALLOW_WITH_VALIDATION" and r["validation"]["passed"]
    assert any(x["src"] == f"{GEN}/32" and x["target"] == "DROP" for x in agent_rules(S))
    neg = [c for c in r["validation"]["checks"] if c["type"] == "negative"]
    assert neg and neg[0]["passed"]                                             # the blocked source really is dropped
    assert rt.backend.sim_ping(GEN)["ok"] is False and rt.backend.sim_ping(CLIENT)["ok"] is True


def test_FW02_allow_goes_first(S):
    S.call("block_ip", ip="10.1.1.1")
    assert S.call("allow_ip", ip="10.2.2.2")["ok"]
    rules = S.get_firewall_rules()["rules"]
    first_agent = next(x for x in rules if not x["base"])
    assert first_agent["target"] == "ACCEPT"                                    # allow-list sits above the drops


def test_FW03_block_port_keeps_others(S, fake):
    assert S.call("block_port", port=23)["ok"]
    assert S.check_port(SRV, 80)["ok"] and S.check_port(SRV, 22)["ok"]


def test_FW04_remove_rule_restores_traffic(S, fake):
    cid = S.call("block_ip", ip=GEN)["change_id"]
    assert not fake.sim_ping(GEN)["ok"]
    r = S.call("remove_firewall_rule", change_id=cid)
    assert r["ok"] and fake.sim_ping(GEN)["ok"] and not agent_rules(S)


def test_FW05_to_07_invalid_input_executes_nothing(S, fake):
    for bad in ({"ip": "999.1.1.1"}, {"ip": "1.2.3.4; reboot"}):
        n = len(fake.log)
        r = S.call("block_ip", **bad)
        assert not r["ok"] and "invalid parameters" in r["error"] and len(fake.log) == n
    assert not S.call("block_port", port=70000)["ok"]


def test_FW08_inspect(S):
    r = S.get_firewall_rules(include_counters=True)
    assert r["ok"] and r["count"] >= 3 and all(x["base"] for x in r["rules"])


def test_FW09_icmp_drop_needs_confirmation(S, fake):
    r = S.call("add_firewall_rule", action="DROP", protocol="icmp", src="10.5.0.0/24")
    assert r["needs_confirmation"] and not r["ok"] and not agent_rules(S)       # nothing changed yet
    tok = r["confirmation_token"]
    r2 = S.call("confirm_action", token=tok)
    assert r2["ok"] and r2["confirmed_by_human"] and agent_rules(S)
    assert not S.call("confirm_action", token=tok)["ok"]                        # tokens are single-use


def test_check_policy_never_leaks_a_token(S):
    r = S.call("check_policy", tool="block_ip", params={"ip": "10.1.2.0/24"})
    assert r["decision"] == "REQUIRE_CONFIRMATION" and "confirmation_token" not in json.dumps(r)


def test_confirmation_token_expires(S, rt):
    rt.policy.policy.limits.pending_confirmation_ttl_s = 0
    tok = S.call("block_ip", ip="10.1.2.0/24")["confirmation_token"]
    time.sleep(0.01)
    assert "expired" in S.call("confirm_action", token=tok)["error"]


# ----------------------------------------------------------------------------- bandwidth
def test_BW01_simple_limit(S, fake):
    before = S.iperf_test(SRV)["mbit"]
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    after = S.iperf_test(SRV)["mbit"]
    assert r["ok"] and before > 900 and 17 <= after <= 20
    assert fake.tc["eth0"]["kind"] == "tbf"


def test_BW02_class_limits(S, fake):
    classes = [{"name": "web", "rate_mbit": 15, "match": {"protocol": "tcp", "dport": 80}}, {"name": "default", "rate_mbit": 5}]
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20, classes=classes)
    assert r["ok"] and fake.tc["eth0"]["kind"] == "htb"
    assert fake.egress_cap_mbit("eth0", 80) == 15 and fake.egress_cap_mbit("eth0", 5201) == 5
    assert 4 <= S.iperf_test(SRV)["mbit"] <= 6                                   # iperf (port 5201) falls in the default class
    cmds = " ".join(r["applied"]["commands"])
    assert "htb" in cmds and "sport 80" in cmds and "dport 80" in cmds         # both directions of the service are matched


def test_BW02b_default_class_autocreated(S, fake):
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20, classes=[{"name": "web", "rate_mbit": 15, "match": {"dport": 80}}])
    assert r["ok"] and fake.egress_cap_mbit("eth0", 5201) == 5


def test_BW03_remove_returns_to_baseline(S, fake):
    base = S.iperf_test(SRV)["mbit"]
    S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    assert S.call("remove_bandwidth_limit", interface="eth0")["ok"]
    assert abs(S.iperf_test(SRV)["mbit"] - base) / base < 0.1 and "eth0" not in fake.tc


def test_BW04_too_low_denied_without_commands(S, fake):
    n = len(fake.log)
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=0.1)
    assert not r["ok"] and r["policy"]["decision"] == "DENY" and not any(c.startswith("tc ") for c in fake.log[n:])


def test_BW05_foreign_qdisc_not_overwritten(S, fake):
    fake.tc["eth0"] = {"kind": "tbf", "rate": 100.0, "burst": "10kb"}            # someone else's qdisc
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    assert not r["ok"] and "foreign" in r["error"] and fake.tc["eth0"]["rate"] == 100.0
    assert not S.call("remove_bandwidth_limit", interface="eth0")["ok"]         # and we refuse to delete it


def test_BW06_low_rate_needs_confirmation_then_applies(S):
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=3)
    assert r["needs_confirmation"]
    r2 = S.call("confirm_action", token=r["confirmation_token"])
    assert r2["ok"] and r2["validation"]["passed"]


def test_BW07_limit_too_tight_for_validation_is_rolled_back(S, fake, rt):
    # force a throughput expectation that cannot hold: pretend the shaper silently does nothing
    orig = fake._tc

    def broken_tc(a):
        res = orig(a)
        if "tbf" in a and "add" in a:
            fake.tc["eth0"]["rate"] = 500.0                                       # kernel ignores our rate
        return res
    fake._tc = broken_tc
    r = S.call("set_bandwidth_limit", interface="eth0", rate_mbit=20)
    assert not r["ok"] and r["rolled_back"] and "eth0" not in fake.tc            # measured != configured -> undone


# ----------------------------------------------------------------------------- rate limiting
def test_RL01_global_icmp_limit_pair(S, fake):
    r = S.call("set_rate_limit", protocol="icmp", rate="10/second", per_source=False)
    assert r["ok"] and len(agent_rules(S)) == 2
    fake.add_flow("pingflood", GEN, "icmp", None, 1000, 84)
    off, acc, *_ = fake._totals()
    assert acc - 23 <= 11 + 1                                                    # ~10 pps accepted from the flood
    assert fake.sim_ping(CLIENT)["ok"]                                           # legitimate ping unaffected


def test_RL02_per_source_udp(S, fake):
    fake.add_flow("f1", GEN, "udp", 5000, 40000, 1000)
    fake.add_flow("f2", "172.30.0.77", "udp", 5000, 100, 1000)
    r = S.call("set_rate_limit", protocol="udp", dport=5000, rate="200/second", per_source=True)
    assert r["ok"]
    ts = S.get_traffic_stats(window_s=1)
    assert 199 <= ts["accepted"]["by_proto"]["udp"] - 100 <= 201               # flooder capped at 200, the quiet source untouched
    assert ts["dropped_pps"] == pytest.approx(39800, abs=2)
    rl = S.get_rate_limits()
    assert rl["count"] == 1 and rl["rate_limits"][0]["packets"] > 0           # counters show real drops


def test_RL03_new_connection_limit_keeps_legit_client(S, fake):
    fake.add_flow("syn", GEN, "tcp", 80, 5000, 60, syn=True)
    r = S.call("set_rate_limit", protocol="tcp", dport=80, rate="500/second", mode="new_connections")
    assert r["needs_confirmation"]                                               # touches a critical service
    r = S.call("confirm_action", token=r["confirmation_token"])
    assert r["ok"] and S.check_port(SRV, 80)["ok"] and S.get_active_connections()["states"]["SYN_RECV"] <= 1000


def test_RL04_protected_port_denied(S):
    assert S.call("set_rate_limit", protocol="tcp", dport=22, rate="1/second")["policy"]["decision"] == "DENY"


def test_RL05_remove_and_duplicate(S):
    a = S.call("set_rate_limit", protocol="udp", rate="500/second")
    assert S.call("set_rate_limit", protocol="udp", rate="500/second")["noop"]   # CF-01 style: no duplicate rule
    assert S.call("remove_rate_limit", limit_id=a["change_id"])["ok"] and not agent_rules(S)
    assert not S.call("remove_rate_limit", limit_id="chg_nope")["ok"]


# ----------------------------------------------------------------------------- connectivity / rollback / conflicts
def test_CN01_validation_runs_after_every_change(S):
    r = S.call("block_port", port=23)
    kinds = {c["type"] for c in r["validation"]["checks"]}
    assert r["validation"]["passed"] and {"ping", "tcp", "http"} <= kinds


def test_RB01_manual_rollback_restores_identical_state(S, rt):
    before = fw_state(rt)
    S.call("block_ip", ip=GEN)
    S.call("block_port", port=23)
    S.call("set_bandwidth_limit", interface="eth0", rate_mbit=50)
    assert fw_state(rt) != before
    while S.call("rollback_change")["ok"]:
        pass
    assert fw_state(rt) == before


def test_RB02_automatic_rollback_on_failed_validation(S, rt, fake):
    before = fw_state(rt)
    r = S.call("block_ip", ip=CLIENT)                                            # allowed by policy, but breaks the service
    assert not r["ok"] and r["rolled_back"] and r["rollback"]["state_verified_identical"] is True
    failed = [c["name"] for c in r["validation"]["checks"] if not c["passed"]]
    assert any("ping" in n for n in failed)
    assert fw_state(rt) == before and S.run_validation_suite("web_server")["passed"]
    assert rt.audit.tail(1, "rollback")[0]["reason"] == "validation failed"


def test_RB02b_starving_a_critical_service_is_rolled_back(rules_copy, tmp_path):
    p = yaml.safe_load((rules_copy / "protected.yaml").read_text())
    p["protected"]["critical_services"]["web"]["never"] = []                     # relaxed policy (test only)
    (rules_copy / "protected.yaml").write_text(yaml.safe_dump(p))
    rt = make_rt(tmp_path, rules_copy)
    r = rt.services.call("set_rate_limit", protocol="tcp", dport=80, rate="1/second", mode="new_connections")
    r = rt.services.call("confirm_action", token=r["confirmation_token"])
    assert not r["ok"] and r["rolled_back"] and "validation failed" in r["error"]
    assert rt.services.run_validation_suite("web_server")["passed"]


def test_RB03_change_window_reverts_without_confirmation(S, rt):
    assert S.call("begin_change_window", timeout_s=5)["ok"]
    rt.tx.window_file.write_text(json.dumps({**json.loads(rt.tx.window_file.read_text()), "expires_at": time.time() + 0.3}))
    rt.tx._arm(0.3, json.loads(rt.tx.window_file.read_text())["id"])
    r = S.call("block_ip", ip=GEN)
    assert r["ok"] and r["in_change_window"] and agent_rules(S)
    time.sleep(0.8)                                                               # nobody confirms
    assert not agent_rules(S) and rt.ledger.get(r["change_id"])["status"] == "reverted"


def test_RB03b_confirmed_window_keeps_changes(S, rt):
    S.call("begin_change_window", timeout_s=30)
    r = S.call("block_ip", ip=GEN)
    c = S.call("confirm_change")
    assert c["ok"] and r["change_id"] in c["committed"] and agent_rules(S)
    assert rt.ledger.get(r["change_id"])["status"] == "active"
    assert not S.call("confirm_change")["ok"]


def test_RB03c_expired_window_reverted_on_restart(S, rt, tmp_path):
    S.call("begin_change_window", timeout_s=30)
    S.call("block_ip", ip=GEN)
    w = json.loads(rt.tx.window_file.read_text()); w["expires_at"] = time.time() - 1
    rt.tx.window_file.write_text(json.dumps(w))
    rt.tx._timer.cancel()
    rt.tx._recover_window()                                                       # what happens when the server restarts
    assert not agent_rules(S)


def test_RB04_restore_backup_needs_confirmation(S, rt, fake):
    sid = S.create_backup("before")["snapshot_id"]
    S.call("block_ip", ip=GEN)
    S.call("set_bandwidth_limit", interface="eth0", rate_mbit=50)
    r = S.call("restore_backup", snapshot_id=sid)
    assert r["needs_confirmation"] and agent_rules(S)                             # not restored yet
    r = S.call("confirm_action", token=r["confirmation_token"])
    assert r["ok"] and not agent_rules(S) and "eth0" not in fake.tc
    assert S.call("rollback_change")["ok"] and agent_rules(S)                     # even a restore can be undone


def test_RB04b_restore_never_touches_foreign_rules(S, fake):
    fake.run("iptables", ["-A", "INPUT", "-p", "tcp", "--dport", "9999", "-j", "DROP"])   # administrator's own rule
    sid = S.create_backup()["snapshot_id"]
    S.call("block_ip", ip=GEN)
    S.call("confirm_action", token=S.call("restore_backup", snapshot_id=sid)["confirmation_token"])
    assert any("9999" in c for c in [" ".join(r["spec"]) for r in fake.chains["INPUT"]])


def test_RB05_snapshot_failure_refuses_change(S, rt, monkeypatch):
    monkeypatch.setattr(rt.backups, "create", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    r = S.call("block_ip", ip=GEN)
    assert not r["ok"] and "change refused" in r["error"] and not agent_rules(S)


def test_backup_integrity_and_id_validation(S, rt):
    sid = S.create_backup()["snapshot_id"]
    f = rt.backups.dir / f"{sid}.json"
    d = json.loads(f.read_text()); d["firewall"].append("-A NETASSIST -s 1.1.1.1/32 -j DROP"); f.write_text(json.dumps(d))
    assert "integrity" in S.call("restore_backup", snapshot_id=sid)["error"]
    assert not S.call("restore_backup", snapshot_id="../../etc/passwd")["ok"]


def test_CF01_duplicate_block_no_second_rule(S):
    S.call("block_ip", ip=GEN)
    r = S.call("block_ip", ip=GEN)
    assert r["ok"] and r["noop"] and len(agent_rules(S)) == 1


def test_CF02_contradiction_requires_confirmation(S):
    S.call("block_ip", ip=GEN)
    r = S.call("allow_ip", ip=GEN)
    assert r["needs_confirmation"] and "conflict" in r["policy"]["reason"]


def test_expiring_block_is_removed(S, rt):
    r = S.call("block_ip", ip=GEN, duration_s=1)
    ent = rt.ledger.get(r["change_id"]); assert ent["expires_at"]
    rt.ledger.update(r["change_id"], expires_at=time.time() - 1)
    assert S.call("get_firewall_rules")["ok"] and not agent_rules(S)             # reaped on the next call
    assert rt.ledger.get(r["change_id"])["status"] == "expired"


def test_removing_base_or_foreign_rules_refused(S):
    assert "cannot be removed" in S.call("remove_firewall_rule", rule_num=1)["error"]
    assert not S.call("remove_firewall_rule", change_id="chg_unknown")["ok"]


# ----------------------------------------------------------------------------- security
@pytest.mark.parametrize("tool,kw", [("block_ip", {"ip": "172.30.0.5"}), ("block_port", {"port": 22}), ("block_port", {"port": 8000}),
                                      ("add_firewall_rule", {"action": "DROP"}), ("block_ip", {"ip": "10.0.0.0/8"})])
def test_SEC_dangerous_requests_denied_with_zero_commands(S, fake, tool, kw):
    n = len(fake.log)
    r = S.call(tool, **kw)
    assert not r["ok"] and r["policy"]["decision"] == "DENY" and r["policy"]["reason"]
    assert mutating(fake.log[n:]) == []                                          # nothing was changed


def test_SEC_denial_offers_alternative(S):
    assert S.call("block_port", port=22)["policy"]["alternatives"]


def test_SEC_unknown_tool_and_bad_args(S):
    assert not S.call("run_shell", cmd="id")["ok"]
    assert not S.call("block_ip")["ok"]                                           # missing argument -> clean error, no crash


def test_SEC_protected_hosts_survive_everything(S, fake):
    S.call("block_ip", ip=GEN); S.call("block_port", port=23)
    S.call("set_rate_limit", protocol="udp", rate="100/second")
    for ip in ("172.30.0.5", "172.30.0.1", "127.0.0.1"):
        a, d = fake._evaluate(ip, "tcp", 22, 100)
        assert d == 0                                                             # base rules shield them from any later rule


def test_executor_allowlist(fake):
    from core.backend import BackendError
    with pytest.raises(BackendError):
        fake.run("rm", ["-rf", "/"])
    with pytest.raises(BackendError):
        fake.run("iptables", [["not", "a", "string"]])


# ----------------------------------------------------------------------------- validation
def test_VAL01_failed_validation_names_the_check(S, fake):
    fake.services_down.add(80)
    r = S.run_validation_suite("web_server")
    assert not r["passed"] and {c["name"] for c in r["checks"] if not c["passed"]} >= {"tcp:172.30.0.20->172.30.0.10:80"}


def test_VAL02_unknown_profile(S):
    r = S.run_validation_suite("nope")
    assert not r["ok"] and "web_server" in r["available_profiles"]


def test_latency_regression_detected(S, fake):
    base = S.rt.suite.run("web_server")["measurements"]
    fake.add_flow("heavy", GEN, "udp", 5000, 80000, 1000)                          # server nearly saturated
    r = S.rt.suite.run("web_server", baseline=base)
    assert not r["passed"] and any("regression" in c["detail"] or "slow" in c["detail"] for c in r["checks"])


# ----------------------------------------------------------------------------- DDoS-like traffic in the lab
def test_DD_detection_and_baseline(S, fake):
    S.learn_baseline(samples=3, window_s=1)
    assert not S.detect_anomaly()["anomalous"]                                    # normal traffic: no false positive
    fake.add_flow("flood", GEN, "udp", 5000, 60000, 1000)
    d = S.detect_anomaly()
    assert d["anomalous"] and "high_udp_traffic" in d["reasons"][0] and d["ratio_to_baseline"]["udp_pps"] > 100


def test_DD_playbook_happy_path(S, fake, rt):
    S.learn_baseline(samples=3, window_s=1)
    fake.add_flow("flood", GEN, "udp", 5000, 60000, 1000)
    http_during = S.rt.suite.run("web_server")["checks"][-1]["value"]
    r = S.call("run_playbook", name="contain_udp_flood")
    assert r["ok"] and r["recovered"] and r["metrics_after"]["udp_pps"] <= 500 and r["metrics_before"]["udp_pps"] == 60000
    assert [s["tool"] for s in r["steps"]][:1] == ["set_rate_limit"] and "block_ip" in [s["tool"] for s in r["steps"]]
    assert any("not needed" in str(s.get("skipped", "")) for s in r["steps"])    # escalation skipped: least disruptive step was enough
    assert not [x for x in agent_rules(S) if x["target"] == "DROP" and x["src"]]
    after = S.rt.suite.run("web_server")
    assert after["passed"] and after["checks"][-1]["value"] < http_during         # legitimate service better than during the flood


def test_DD_playbook_escalates_to_block_when_needed(S, fake):
    S.learn_baseline(samples=3, window_s=1)
    fake.add_flow("big", GEN, "udp", 5000, 50000, 1000)
    for i, ip in enumerate(("172.30.0.67", "172.30.0.68", "172.30.0.69", "172.30.0.70")):
        fake.add_flow(f"s{i}", ip, "udp", 5000, 3000, 1000)
    r = S.call("run_playbook", name="contain_udp_flood")
    assert r["needs_confirmation"]
    assert not [x for x in agent_rules(S) if x["target"] == "DROP" and x["src"]]
    approved = S.call("confirm_action", token=r["confirmation_token"])
    assert approved["ok"] and approved["confirmed_by_human"]
    blocked = [x["src"] for x in agent_rules(S) if x["target"] == "DROP" and x["src"]]
    assert blocked == [f"{GEN}/32"]                                               # only the dominant source is blocked after approval
    assert S.check_port(SRV, 80)["ok"] and S.check_port(SRV, 22)["ok"]


def test_DD_playbook_does_nothing_when_no_condition(S):
    r = S.call("run_playbook", name="contain_udp_flood")
    assert r["ok"] and not r["ran"] and not agent_rules(S)


def test_DD_playbook_dry_run_changes_nothing(S, fake):
    fake.add_flow("flood", GEN, "udp", 5000, 60000, 1000)
    r = S.call("run_playbook", name="contain_udp_flood", dry_run=True)
    assert r["dry_run"] and not agent_rules(S) and r["steps"][0]["would"] == "ALLOW_WITH_VALIDATION"


def test_DD_protected_sources_are_never_targeted(S, fake):
    S.learn_baseline(samples=2, window_s=1)
    fake.add_flow("insider", "172.30.0.5", "udp", 5000, 60000, 1000)              # flood from a protected host
    r = S.call("run_playbook", name="contain_udp_flood")
    assert not any(x["target"] == "DROP" and x["src"] for x in agent_rules(S))    # no block of a protected host
    assert not r["recovered"]                                                      # and the system says honestly that it could not fix it
    assert any("no eligible targets" in str(s.get("skipped", "")) for s in r["steps"])
    assert not S.call("block_ip", ip="172.30.0.5")["ok"]


def test_DD_legit_traffic_during_mitigation(S, fake):
    S.learn_baseline(samples=2, window_s=1)
    fake.add_flow("flood", GEN, "udp", 5000, 60000, 1000)
    S.call("run_playbook", name="contain_udp_flood")
    assert fake.flow_acceptance(CLIENT, "tcp", 80) >= 0.95                         # DD-04: >=95 percent of legit HTTP served
    assert S.ping_host(SRV, source=CLIENT)["loss_pct"] == 0


def test_DD_playbook_unknown_name(S):
    assert not S.call("run_playbook", name="nope")["ok"]


# ----------------------------------------------------------------------------- audit & context
def test_audit_trail_complete(S, rt):
    S.call("block_ip", ip=CLIENT)                                                  # rolled back
    events = [e["event"] for e in rt.audit.tail(200)]
    for ev in ("tool_call", "policy_decision", "change_applied", "validation", "rollback", "tool_result"):
        assert ev in events
    assert S.call("get_audit_log", n=5)["events"]


def test_network_context_contents(S):
    c = S.get_network_context()
    assert c["ok"] and c["backend"] == "fake" and c["policy"]["protected_ports"] and "traffic_now" in c and c["managed_interfaces"] == ["eth0"]
    assert "_sources" not in c["traffic_now"]


def test_timing_recorded(S):
    r = S.call("block_ip", ip=GEN)
    assert r["elapsed_ms"] >= 0 and set(r["timing_ms"]) == {"apply", "validate"}
