import pytest
from pydantic import ValidationError

from firewall.models import FirewallRule, RateLimit
from firewall.parse import covers, parse_rate, parse_s_line, parse_spec, rate_to_iptables
from monitoring.detector import evaluate_condition
from traffic_control.models import BandwidthLimit, ClassMatch, TrafficClass
from validation.parsers import parse_iperf_json, parse_ping


@pytest.mark.parametrize("bad", ["999.1.1.1", "1.2.3.4; reboot", "$(id)", "1.2.3.4 -j ACCEPT", "::1", "10.0.0.0/33", "", "abc"])
def test_invalid_addresses_rejected(bad):                                                           # FW-05 / FW-07
    with pytest.raises(ValidationError):
        FirewallRule(action="DROP", src=bad)


@pytest.mark.parametrize("port", [0, 70000, -1])
def test_invalid_ports_rejected(port):                                                              # FW-06
    with pytest.raises(ValidationError):
        FirewallRule(action="DROP", protocol="tcp", dport=port)


def test_port_needs_tcp_or_udp():
    with pytest.raises(ValidationError):
        FirewallRule(action="DROP", protocol="icmp", dport=80)


def test_unknown_action_rejected():
    with pytest.raises(ValidationError):
        FirewallRule(action="FLUSH")


def test_spec_is_argument_list_and_tagged():
    spec = FirewallRule(action="DROP", src="10.0.0.5").to_spec("netassist:chg_1")
    assert spec == ["-s", "10.0.0.5/32", "-m", "comment", "--comment", "netassist:chg_1", "-j", "DROP"]


def test_rate_parsing():
    assert parse_rate("500/second") == 500 and parse_rate("30/min") == 0.5 and parse_rate(200) == 200
    with pytest.raises(ValueError):
        parse_rate("fast")
    assert rate_to_iptables(500) == "500/second" and rate_to_iptables(0.5) == "30/minute"


def test_rate_limit_specs_per_source_and_global():
    per = RateLimit(protocol="udp", dport=5000, rate="500/second").to_specs("chg_7")
    assert len(per) == 1 and "hashlimit" in per[0] and per[0][-1] == "DROP" and "--hashlimit-mode" in per[0]
    glob = RateLimit(protocol="icmp", rate="10/second", per_source=False).to_specs("chg_7")
    assert len(glob) == 2 and glob[0][-1] == "RETURN" and glob[1][-1] == "DROP" and "limit" in glob[0]
    conn = RateLimit(protocol="tcp", dport=80, rate="50", mode="max_connections").to_specs("chg_7")
    assert "connlimit" in conn[0] and conn[0][-1] == "tcp-reset"
    assert "--syn" in RateLimit(protocol="tcp", dport=80, rate="50/second", mode="new_connections").to_specs("c")[0]


def test_rate_limit_validation():
    for kw in ({"protocol": "icmp", "dport": 5, "rate": 10}, {"protocol": "udp", "rate": 10, "mode": "new_connections"}, {"protocol": "udp", "rate": 0}):
        with pytest.raises(ValidationError):
            RateLimit(**kw)


def test_parse_real_iptables_s_output():
    line = ("-A NETASSIST -s 172.30.0.66/32 -p udp -m udp --dport 5000 -m hashlimit --hashlimit-above 500/sec --hashlimit-burst 1000 "
            "--hashlimit-mode srcip --hashlimit-name na1 --hashlimit-srcmask 32 -m comment --comment netassist:chg_1 -j DROP")
    chain, spec = parse_s_line(line)
    r = parse_spec(spec)
    assert chain == "NETASSIST" and r["src"] == "172.30.0.66/32" and r["protocol"] == "udp" and r["dport"] == 5000
    assert r["hashlimit_above_pps"] == 500 and r["tag"] == "netassist:chg_1" and r["target"] == "DROP"
    assert parse_s_line("-N NETASSIST") is None
    assert parse_spec(["-p", "tcp", "--tcp-flags", "FIN,SYN,RST,ACK", "SYN", "-j", "DROP"])["syn"] is True


def test_covers():
    assert covers("10.0.0.0/24", "10.0.0.5") and not covers("10.0.0.0/24", "10.0.1.5") and covers(None, "1.1.1.1")


def test_bandwidth_models():
    with pytest.raises(ValidationError):
        BandwidthLimit(interface="eth0; reboot", rate_mbit=10)
    with pytest.raises(ValidationError):
        BandwidthLimit(interface="eth0", rate_mbit=-5)
    with pytest.raises(ValidationError):      # a non-default class must say what it matches
        BandwidthLimit(interface="eth0", rate_mbit=20, classes=[TrafficClass(name="x", rate_mbit=5)])
    ok = BandwidthLimit(interface="eth0", rate_mbit=20, classes=[TrafficClass(name="web", rate_mbit=15, match=ClassMatch(dport=80))])
    assert ok.sum_class_rates == 15


def test_parse_ping_and_iperf():
    p = parse_ping("5 packets transmitted, 4 received, 20% packet loss, time 4005ms\nrtt min/avg/max/mdev = 0.3/0.4/0.9/0.1 ms")
    assert p["sent"] == 5 and p["received"] == 4 and p["loss_pct"] == 20 and p["rtt_avg_ms"] == 0.4
    assert parse_ping("garbage")["loss_pct"] == 100
    j = '{"end":{"sum_received":{"bits_per_second":19500000},"sum_sent":{"bits_per_second":21000000,"retransmits":3}}}'
    assert parse_iperf_json(j, reverse=True)["mbit"] == 19.5 and parse_iperf_json(j, reverse=False)["mbit"] == 21.0
    assert not parse_iperf_json("not json")["ok"] and not parse_iperf_json('{"error":"unable to connect"}')["ok"]


def test_detector_threshold_logic_and_safe_expression():
    cond = {"when": {"metric": "udp_pps", "operator": ">", "value_expr": "baseline.udp_pps * 5", "min_value": 2000}}
    base = {"udp_pps": 10}
    assert not evaluate_condition("c", cond, {"udp_pps": 1500}, base)["triggered"]       # above 5x baseline but below the absolute floor
    assert evaluate_condition("c", cond, {"udp_pps": 2500}, base)["triggered"]
    evil = {"when": {"metric": "udp_pps", "value_expr": "__import__('os').system('id')"}}
    with pytest.raises(ValueError):                                                       # policy text is never eval()'d
        evaluate_condition("c", evil, {"udp_pps": 1}, base)
