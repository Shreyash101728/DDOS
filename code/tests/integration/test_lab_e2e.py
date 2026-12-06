"""End-to-end checks against the RUNNING lab, over real MCP, with real tc, iptables, iperf3 and generated traffic.
Run from the agent container: make lab-e2e. Each test restores what it changes."""
import asyncio
import json
import os
import time
import urllib.parse
import urllib.request

import pytest

from agent.mcp_client import McpClient

pytestmark = pytest.mark.lab
URL = os.environ.get("NETASSIST_LAB_MCP_URL") or os.environ.get("NETASSIST_MCP_URL")
SERVER, CLIENT, GEN = "172.30.0.10", "172.30.0.20", "172.30.0.66"
if not URL:
    pytest.skip("no lab: set NETASSIST_MCP_URL", allow_module_level=True)


def flood(pps, seconds, port=5000):
    q = urllib.parse.urlencode({"target": SERVER, "port": port, "pps": pps, "duration": seconds})
    with urllib.request.urlopen(f"http://{GEN}:9000/flood?{q}", timeout=5) as r:
        assert json.loads(r.read())["ok"]


@pytest.fixture
async def c():
    async with McpClient(URL) as m:
        yield m
        await m.call("remove_bandwidth_limit", {"interface": "eth0"})
        await m.call("unblock_ip", {"ip": GEN})
        for x in (await m.call("get_rate_limits"))["rate_limits"]:
            await m.call("remove_rate_limit", {"limit_id": x["tag"].split(":", 1)[1]})


async def test_bandwidth_is_enforced_in_the_kernel_and_measured(c):
    r = await c.call("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 20})
    assert r["ok"], r
    e = r["enforcement"]
    assert e["enforced"] and "tbf rate 20 Mbit/s" in e["kernel"] and 16 <= e["measured_mbit"] <= 24 and e["measured_before_mbit"] > 100
    show = await c.call("get_bandwidth_config", {"interface": "eth0"})
    assert show["enforced"] and show["ours"] and show["root_qdisc"] == "tbf" and show["kernel"]["sent_bytes"] > 0
    independent = await c.call("iperf_test", {"target": SERVER, "duration_s": 3})
    assert 16 <= independent["mbit"] <= 24


async def test_removing_the_limit_clears_the_kernel_and_restores_speed(c):
    assert (await c.call("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 20}))["ok"]
    r = await c.call("remove_bandwidth_limit", {"interface": "eth0"})
    assert r["ok"], r
    show = await c.call("get_bandwidth_config", {"interface": "eth0"})
    assert show["root_qdisc"] not in ("tbf", "htb") and not show["configured"]
    assert (await c.call("iperf_test", {"target": SERVER, "duration_s": 3}))["mbit"] > 100


async def test_htb_classes_shape_the_default_class(c):
    r = await c.call("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 30, "classes": [
        {"name": "web", "rate_mbit": 20, "match": {"protocol": "tcp", "dport": 80}}, {"name": "default", "rate_mbit": 10}]})
    assert r["ok"], r
    assert r["enforcement"]["kernel"].startswith("htb") and 8 <= r["enforcement"]["measured_mbit"] <= 12


async def test_rollback_restores_the_kernel(c):
    assert (await c.call("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 20}))["ok"]
    assert (await c.call("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 50}))["ok"]
    r = await c.call("rollback_change")
    assert r["ok"], r
    show = await c.call("get_bandwidth_config", {"interface": "eth0"})
    assert show["enforced"] and show["kernel"]["rate_mbit"] == 20


async def test_block_unblock_cycle_and_duplicates(c):
    r = await c.call("block_ip", {"ip": GEN})
    assert r["ok"], r
    neg = next(x for x in r["validation"]["checks"] if x["type"] == "negative")
    assert "packets counted by the rule" in neg["measured"] and neg["value"] > 0
    assert (await c.call("ping_host", {"host": SERVER, "source": GEN, "count": 2}))["ok"] is False
    assert (await c.call("block_ip", {"ip": GEN}))["noop"]
    rules = [x for x in (await c.call("get_firewall_rules"))["rules"] if not x["base"]]
    assert len(rules) == 1 and rules[0]["src"] == f"{GEN}/32"
    assert (await c.call("ping_host", {"host": SERVER, "source": CLIENT, "count": 2}))["ok"]    # the legitimate client is unaffected
    r = await c.call("unblock_ip", {"ip": GEN})
    assert r["ok"], r
    assert next(x for x in r["validation"]["checks"] if x["type"] == "reachable")["measured"] == "reachable"
    assert (await c.call("ping_host", {"host": SERVER, "source": GEN, "count": 2}))["ok"]
    assert not [x for x in (await c.call("get_firewall_rules"))["rules"] if not x["base"]]
    assert (await c.call("unblock_ip", {"ip": GEN}))["noop"]


async def test_protected_targets_stay_denied(c):
    assert (await c.call("block_ip", {"ip": "172.30.0.5"}))["policy"]["decision"] == "DENY"
    assert (await c.call("block_port", {"port": 22}))["policy"]["decision"] == "DENY"
    assert (await c.call("set_bandwidth_limit", {"interface": "eth0", "rate_mbit": 0.1}))["policy"]["decision"] == "DENY"


async def test_monitoring_is_accurate_under_real_flood(c):
    flood(5000, 6)
    time.sleep(1)
    t = await c.call("get_traffic_stats", {"interface": "eth0", "window_s": 2, "top_n": 3})
    assert 4000 <= t["offered"]["pps"] <= 6000, t
    assert 4000 <= t["accepted"]["by_proto"]["udp"] <= 6000, t               # a closed UDP port still counts as accepted by the firewall
    assert t["sources"][0]["ip"] == GEN and t["sources"][0]["share_pct"] > 90 and 4000 <= t["sources"][0]["pps"] <= 6000, t
    assert t["ports"][0]["port"] == 5000 and t["capture_ratio"] > 0.8, t
    time.sleep(6)


async def test_monitoring_separates_offered_accepted_dropped(c):
    assert (await c.call("block_ip", {"ip": GEN}))["ok"]
    flood(5000, 6)
    time.sleep(1)
    t = await c.call("get_traffic_stats", {"interface": "eth0", "window_s": 2})
    assert 4000 <= t["offered"]["pps"] <= 6000 and 4000 <= t["dropped_pps"] <= 6000, t
    assert t["accepted"]["by_proto"]["udp"] < 200, t
    assert t["sources"][0]["ip"] == GEN and t["sources"][0]["blocked"] is True, t
    time.sleep(6)


async def test_per_source_rate_limit_caps_a_real_flood(c):
    r = await c.call("set_rate_limit", {"protocol": "udp", "dport": 5000, "rate": "500/second", "per_source": True})
    assert r["ok"], r
    flood(5000, 6)
    time.sleep(1)
    t = await c.call("get_traffic_stats", {"interface": "eth0", "window_s": 2})
    assert t["accepted"]["by_proto"]["udp"] < 800 and t["dropped_pps"] > 3500, t
    time.sleep(6)


async def test_rate_limit_also_caps_udp_flows_the_server_answers(c):
    """iperf3 -u gets a reply, so conntrack marks it ESTABLISHED. It must still be limited."""
    r = await c.call("set_rate_limit", {"protocol": "udp", "dport": 5201, "rate": "100/second", "per_source": True})
    assert r["ok"], r
    t = await c.call("iperf_test", {"target": SERVER, "protocol": "udp", "bandwidth_mbit": 20, "reverse": False, "duration_s": 3, "source": GEN})
    assert t["ok"] and t["loss_pct"] > 50, t


async def test_established_tcp_from_a_blocked_host_is_cut(c):
    full = await c.call("iperf_test", {"target": SERVER, "duration_s": 2, "reverse": False, "source": GEN})
    assert full["ok"] and full["mbit"] > 100
    run = asyncio.create_task(c.call("iperf_test", {"target": SERVER, "duration_s": 8, "reverse": False, "source": GEN}))
    await asyncio.sleep(2.5)
    assert (await c.call("block_ip", {"ip": GEN}))["ok"]
    r = await run
    assert not r.get("ok") or r["mbit"] < full["mbit"] * 0.6, (full, r)        # a stream that kept running would average the full rate


async def test_blocked_host_still_answers_validation_probes(c):
    r = await c.call("block_ip", {"ip": GEN})
    assert r["ok"]
    assert "skipped" not in next(x for x in r["validation"]["checks"] if x["type"] == "negative")["measured"]


async def test_ssh_port_survives_a_block_of_another_host(c):
    assert (await c.call("block_ip", {"ip": GEN}))["ok"]
    assert (await c.call("check_port", {"host": SERVER, "port": 22, "source": CLIENT}))["ok"]


async def test_idle_reading_says_so(c):
    time.sleep(1)
    t = await c.call("get_interface_stats", {"interface": "eth0", "window_s": 1})
    assert t["ok"] and t["elapsed_s"] < 1.5
