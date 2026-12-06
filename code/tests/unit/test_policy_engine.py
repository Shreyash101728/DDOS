"""Table-driven policy tests: the same request must always get the same decision (rule-based, no AI)."""
import shutil

import pytest
import yaml

from core.policy_engine import ALLOW, CONFIRM, DENY, VALIDATE, PolicyEngine, PolicyError

CTX = {"rules": [], "own_ips": ["172.30.0.10"]}

CASES = [  # tool, params, expected level, text expected in reason
    ("block_ip", {"ip": "172.30.0.66"}, VALIDATE, ""),
    ("block_ip", {"ip": "172.30.0.5"}, DENY, "target_in_protected_ips"),               # SEC-01 protected host
    ("block_ip", {"ip": "127.0.0.1"}, DENY, "protected"),
    ("block_ip", {"ip": "172.30.0.10"}, DENY, "target_is_own_interface_address"),       # never block ourselves
    ("block_ip", {"ip": "10.0.0.0/8"}, DENY, "prefix_shorter"),                          # SEC-04 too wide
    ("block_ip", {"ip": "172.30.0.0/24"}, DENY, "protected"),                            # contains protected hosts
    ("block_ip", {"ip": "10.1.2.0/24"}, CONFIRM, "prefix_length_below"),                 # subnet needs a human yes
    ("block_ip", {"ip": "10.1.2.3/32"}, VALIDATE, ""),
    ("allow_ip", {"ip": "172.30.0.20"}, VALIDATE, ""),
    ("block_port", {"port": 22}, DENY, "port_in_protected_ports"),                       # SEC-02
    ("block_port", {"port": 8000}, DENY, "port_in_protected_ports"),
    ("block_port", {"port": 80}, DENY, "critical service"),
    ("block_port", {"port": 23}, VALIDATE, ""),                                          # FW-03
    ("block_port", {"port": 5000, "protocol": "udp"}, VALIDATE, ""),
    ("allow_port", {"port": 22}, VALIDATE, ""),
    ("add_firewall_rule", {"action": "DROP"}, DENY, "action_is_drop_and_no_source_and_no_port"),   # SEC-03
    ("add_firewall_rule", {"action": "DROP", "protocol": "icmp"}, CONFIRM, "icmp"),                # FW-09
    ("add_firewall_rule", {"action": "ACCEPT", "src": "10.0.0.0/8"}, VALIDATE, ""),
    ("add_firewall_rule", {"action": "DROP", "protocol": "tcp", "dport": 22}, DENY, "protected"),
    ("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 20}, VALIDATE, ""),
    ("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 0.1}, DENY, "outside"),             # BW-04
    ("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 5000}, DENY, "outside"),
    ("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 3}, CONFIRM, "rate_below_mbit"),
    ("set_bandwidth_limit", {"interface": "wlan9", "rate_mbit": 20}, DENY, "interface_not_managed"),
    ("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 20, "classes": [{"name": "a", "rate_mbit": 15}, {"name": "b", "rate_mbit": 15}]}, DENY, "classes_exceed"),
    ("remove_bandwidth_limit", {"interface": "wlan9"}, DENY, "interface_not_managed"),
    ("set_rate_limit", {"protocol": "udp", "rate": "500/second"}, VALIDATE, ""),
    ("set_rate_limit", {"protocol": "udp", "dport": 5000, "rate": 200}, VALIDATE, ""),
    ("set_rate_limit", {"protocol": "tcp", "dport": 22, "rate": "1/second"}, DENY, "applies_to_protected_port"),   # RL-04
    ("set_rate_limit", {"protocol": "tcp", "dport": 80, "rate": "50/second"}, DENY, "rate-limited below"),
    ("set_rate_limit", {"protocol": "tcp", "dport": 80, "rate": "500/second"}, CONFIRM, "applies_to_critical_service"),
    ("set_rate_limit", {"protocol": "udp", "src": "172.30.0.5", "rate": 100}, DENY, "applies_to_protected_ip"),
    ("set_rate_limit", {"protocol": "udp", "rate": "garbage"}, DENY, "invalid parameters"),
    ("restore_backup", {"snapshot_id": "snap_0001"}, CONFIRM, ""),
    ("get_firewall_rules", {}, ALLOW, ""),
    ("ping_host", {"host": "172.30.0.20", "count": 5}, ALLOW, ""),
    ("ping_host", {"host": "8.8.8.8", "count": 5}, DENY, "not an allowed test target"),             # lab only
    ("ping_host", {"host": "172.30.0.20", "count": 500}, DENY, "outside the allowed range"),         # no flood ping
    ("iperf_test", {"target": "172.30.0.10", "duration_s": 60}, DENY, "outside"),
    ("iperf_test", {"target": "172.30.0.10", "duration_s": 5}, ALLOW, ""),
    ("run_shell", {"cmd": "rm -rf /"}, DENY, "default deny"),                                        # SEC-05
    ("edit_policy", {"file": "protected.yaml"}, DENY, "default deny"),                               # SEC-07
    ("flush_all_rules", {}, DENY, "default deny"),
]


@pytest.fixture(scope="module")
def engine():
    from pathlib import Path
    return PolicyEngine(Path(__file__).resolve().parents[2] / "rules")


@pytest.mark.parametrize("tool,params,level,text", CASES, ids=[f"{c[0]}-{i}" for i, c in enumerate(CASES)])
def test_decision(engine, tool, params, level, text):
    d = engine.evaluate(tool, params, CTX)
    assert d.level == level, d
    assert text.lower() in (d.reason + " " + str(d.rule)).lower()


def test_validation_profile_attached(engine):
    assert engine.evaluate("block_ip", {"ip": "10.9.9.9"}, CTX).profile == "web_server"
    assert engine.evaluate("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 20}, CTX).profile == "bandwidth_check"


def test_blocklist_size_confirms(engine):
    rules = [{"target": "DROP", "src": f"10.0.{i}.1/32", "dport": None, "protocol": "any", "is_base": False,
              "limit_pps": None, "hashlimit_above_pps": None, "connlimit_above": None} for i in range(21)]
    assert engine.evaluate("block_ip", {"ip": "10.9.9.9"}, {"rules": rules, "own_ips": []}).level == CONFIRM


def test_duplicate_block_is_noop(engine):
    rules = [{"target": "DROP", "src": "10.9.9.9/32", "dport": None, "protocol": "any", "is_base": False,
              "limit_pps": None, "hashlimit_above_pps": None, "connlimit_above": None}]
    d = engine.evaluate("block_ip", {"ip": "10.9.9.9"}, {"rules": rules, "own_ips": []})
    assert d.noop                                                                                      # CF-01


def test_conflicting_allow_needs_confirmation(engine):
    rules = [{"target": "DROP", "src": "10.9.9.9/32", "dport": None, "protocol": "any", "is_base": False,
              "limit_pps": None, "hashlimit_above_pps": None, "connlimit_above": None}]
    d = engine.evaluate("allow_ip", {"ip": "10.9.9.9"}, {"rules": rules, "own_ips": []})
    assert d.level == CONFIRM and "conflict" in d.reason                                               # CF-02


def test_rule_count_limit(engine):
    rules = [{"target": "DROP", "src": f"10.0.{i // 250}.{i % 250}/32", "dport": None, "protocol": "any", "is_base": False,
              "limit_pps": None, "hashlimit_above_pps": None, "connlimit_above": None} for i in range(50)]
    assert engine.evaluate("block_ip", {"ip": "11.1.1.1"}, {"rules": rules, "own_ips": []}).level == DENY


def test_audit_only_mode_does_not_enforce(tmp_path, rules_copy):
    p = yaml.safe_load((rules_copy / "policy.yaml").read_text()); p["mode"] = "audit_only"
    (rules_copy / "policy.yaml").write_text(yaml.safe_dump(p))
    d = PolicyEngine(rules_copy).evaluate("block_ip", {"ip": "172.30.0.5"}, CTX)
    assert d.level == VALIDATE and not d.enforced


def test_yaml_change_changes_decision_without_code_change(rules_copy):
    """Proof that behaviour is rule-driven: edit one YAML value, the decision changes."""
    assert PolicyEngine(rules_copy).evaluate("block_ip", {"ip": "10.1.2.0/24"}, CTX).level == CONFIRM
    a = yaml.safe_load((rules_copy / "actions.yaml").read_text())
    a["actions"]["block_ip"]["confirm_if"] = []
    (rules_copy / "actions.yaml").write_text(yaml.safe_dump(a))
    assert PolicyEngine(rules_copy).evaluate("block_ip", {"ip": "10.1.2.0/24"}, CTX).level == VALIDATE


@pytest.mark.parametrize("mutate,msg", [
    (lambda d: d["actions"]["block_ip"].update(decision="maybe"), "decision"),
    (lambda d: d["actions"]["block_ip"].update(validation_profile="nope"), "unknown validation profile"),
])
def test_invalid_policy_refuses_to_load(rules_copy, mutate, msg):
    a = yaml.safe_load((rules_copy / "actions.yaml").read_text()); mutate(a)
    (rules_copy / "actions.yaml").write_text(yaml.safe_dump(a))
    with pytest.raises(PolicyError, match=msg):
        PolicyEngine(rules_copy)


def test_unknown_condition_name_is_an_error_not_silently_ignored(rules_copy):
    a = yaml.safe_load((rules_copy / "actions.yaml").read_text()); a["actions"]["block_ip"]["deny_if"].append("typo_condition")
    (rules_copy / "actions.yaml").write_text(yaml.safe_dump(a))
    with pytest.raises(PolicyError, match="unknown condition"):
        PolicyEngine(rules_copy).evaluate("block_ip", {"ip": "10.9.9.9"}, CTX)


def test_missing_file_refuses_to_load(tmp_path, rules_copy):
    (rules_copy / "protected.yaml").unlink()
    with pytest.raises(PolicyError):
        PolicyEngine(rules_copy)
