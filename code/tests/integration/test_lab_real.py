"""REAL-kernel tests. Run INSIDE the lab server container (root + NET_ADMIN):
      docker compose -f docker/docker-compose.yml exec server python -m pytest -q -m real tests/integration/test_lab_real.py
They verify that every command NetAssist generates is accepted by the real iptables/tc and behaves as modelled."""
import os
import shutil

import pytest

from core.backend import RealBackend
from firewall.iptables_wrapper import IptablesWrapper
from firewall.models import FirewallRule, RateLimit
from traffic_control.models import BandwidthLimit, ClassMatch, TrafficClass
from traffic_control.tc_wrapper import TcWrapper

pytestmark = [pytest.mark.real, pytest.mark.skipif(not (shutil.which("iptables") and shutil.which("tc") and os.geteuid() == 0),
                                                   reason="needs root with iptables and tc (run inside the lab container)")]
PROTECTED = {"ips": [{"ip": "172.30.0.5"}], "ports": [{"port": 22, "protocol": "tcp"}]}
IFACE = os.environ.get("NETASSIST_IFACE", "eth0")


@pytest.fixture
def fw():
    b = RealBackend()
    w = IptablesWrapper(b, PROTECTED)
    w.ensure_chain()
    w.flush_agent_rules()
    yield w
    w.flush_agent_rules()


@pytest.fixture
def tc(tmp_path):
    t = TcWrapper(RealBackend(), tmp_path / "tc.json")
    yield t
    t.clear(IFACE)


def test_base_rules_installed_and_parsed(fw):
    rules = fw.list_rules()
    assert any(r["ctstate"] for r in rules) and sum(r["is_base"] for r in rules) >= 2 + len(PROTECTED["ips"]) + len(PROTECTED["ports"])    # >=: a running server may have installed its full list


def test_block_rule_roundtrip_and_snapshot_restore(fw):
    snap0 = fw.snapshot()
    fw.add(FirewallRule(action="DROP", src="10.99.0.5").to_spec("netassist:t1"))
    assert any(r["src"] == "10.99.0.5/32" and r["target"] == "DROP" for r in fw.agent_rules())
    snap1 = fw.snapshot()
    removed = fw.delete_tag("netassist:t1")
    assert removed and fw.snapshot() == snap0
    fw.restore(snap1)
    assert fw.snapshot() == snap1


@pytest.mark.parametrize("kw", [
    {"protocol": "udp", "dport": 5000, "rate": "500/second"},
    {"protocol": "icmp", "rate": "10/second", "per_source": False},
    {"protocol": "tcp", "dport": 8080, "rate": "50/second", "mode": "new_connections"},
    {"protocol": "tcp", "dport": 8080, "rate": "20", "mode": "max_connections"},
])
def test_rate_limit_specs_accepted_by_real_iptables(fw, kw):
    for spec in RateLimit(**kw).to_specs("t2"):
        fw.add(spec)
    got = [r for r in fw.agent_rules() if r["tag"] == "netassist:t2"]
    assert got and (got[0]["hashlimit_above_pps"] or got[0]["limit_pps"] or got[0]["connlimit_above"])


def test_tcp_packet_rate_limit_ordering(fw):
    # An explicit allow rule must remain ahead of blocks and limits.
    fw.add(FirewallRule(action="ACCEPT", src="10.99.0.1").to_spec("netassist:allow"), "top")

    # Blocks must be evaluated before rate-limit RETURN rules.
    fw.add(FirewallRule(action="DROP", src="10.99.0.2").to_spec("netassist:block"), "block")

    # Insert global TCP packet-limit rules in reverse to preserve RETURN -> DROP.
    specs = RateLimit(
        protocol="tcp", dport=5201, rate=10,
        per_source=False, mode="packets"
    ).to_specs("ordering")
    for spec in specs:
        fw.add(spec, "before_established")

    rules = fw.list_rules()
    positions = {r["tag"]: r["num"] for r in rules if r["tag"]}

    allow_pos = positions["netassist:allow"]
    block_pos = positions["netassist:block"]
    limit_rules = [r for r in rules if r["tag"] == "netassist:ordering"]
    established_pos = next(
        r["num"] for r in rules
        if r["is_base"] and r["ctstate"] and "ESTABLISHED" in r["ctstate"]
    )

    assert allow_pos < block_pos
    assert block_pos < min(r["num"] for r in limit_rules)
    assert [r["target"] for r in sorted(limit_rules, key=lambda r: r["num"])] == ["RETURN", "DROP"]
    assert max(r["num"] for r in limit_rules) < established_pos


def test_counters_parse(fw):
    fw.add(FirewallRule(action="DROP", src="10.99.0.6").to_spec("netassist:t3"))
    assert all({"num", "pkts", "bytes", "target"} <= set(c) for c in fw.counters())


def test_tbf_cap_and_removal(tc):
    tc.set_limit(BandwidthLimit(interface=IFACE, rate_mbit=20))
    assert tc.show(IFACE)["root_qdisc"] == "tbf" and tc.show(IFACE)["ours"]
    assert tc.clear(IFACE) and tc.root_kind(IFACE) != "tbf"


def test_htb_classes_accepted(tc):
    tc.set_limit(BandwidthLimit(interface=IFACE, rate_mbit=20, classes=[
        TrafficClass(name="web", rate_mbit=15, match=ClassMatch(protocol="tcp", dport=80)), TrafficClass(name="default", rate_mbit=5)]))
    s = tc.show(IFACE)
    assert s["root_qdisc"] == "htb" and any("1:10" in c for c in s["classes"]) and s["filters"]


def test_foreign_qdisc_is_not_replaced(tc):
    b = RealBackend()
    b.run("tc", ["qdisc", "replace", "dev", IFACE, "root", "tbf", "rate", "100mbit", "burst", "32kb", "latency", "50ms"])
    try:
        ok, why = tc.can_replace(IFACE)
        assert not ok and "foreign" in why
    finally:
        b.run("tc", ["qdisc", "del", "dev", IFACE, "root"])
