"""NetAssist MCP server (FastMCP). The ONLY door through which the assistant can touch the network.

Every function below is a thin wrapper: all logic, policy checks, validation and rollback live in core/services.py.
Note what is NOT here: no shell tool, no policy-editing tool, no 'confirmed' parameter (humans confirm out of band).

Run:  python -m mcp_server.server                      (stdio, for local development / MCP Inspector)
      python -m mcp_server.server --http 0.0.0.0 8000   (streamable HTTP, used inside Docker)"""
from __future__ import annotations
import logging
import sys
import threading
import time
from typing import Any

from fastmcp import FastMCP

from core.confirm_secret import file_secret, matches, secret_file, simulation_secret
from core.runtime import get_runtime

logging.basicConfig(stream=sys.stderr, level=logging.INFO)   # never print to stdout: it carries the MCP stream
mcp = FastMCP("netassist")


def _s(_tool: str, /, **kw) -> dict:
    return get_runtime().services.call(_tool, **kw)


# ----------------------------------------------------------------------------- firewall
@mcp.tool()
def get_firewall_rules(include_counters: bool = False) -> dict:
    """List the firewall rules in the assistant's chain (NETASSIST). Read-only. Base rules at the top protect established
    traffic and protected hosts/ports. Set include_counters=true to see how many packets each rule matched."""
    return _s("get_firewall_rules", include_counters=include_counters)


@mcp.tool()
def block_ip(ip: str, duration_s: int | None = None, dry_run: bool = False) -> dict:
    """Block inbound traffic from one IPv4 address or CIDR (never wider than /24). Protected hosts cannot be blocked.
    Blocks are temporary by default (policy default, 1 hour); pass duration_s to change it. After applying, connectivity of
    legitimate clients is validated and the change is rolled back automatically if anything broke. Use dry_run=true to preview."""
    return _s("block_ip", ip=ip, duration_s=duration_s, dry_run=dry_run)


@mcp.tool()
def unblock_ip(ip: str, dry_run: bool = False) -> dict:
    """Remove the block on an IPv4 address or CIDR so the firewall treats it normally again. Use this for 'unblock' or 'remove the block'.
    Reachability from that host is tested afterwards."""
    return _s("unblock_ip", ip=ip, dry_run=dry_run)


@mcp.tool()
def allow_ip(ip: str, dry_run: bool = False) -> dict:
    """Allow-list an IPv4 address or CIDR: its traffic is accepted before any drop or rate-limit rule in the assistant chain.
    If the address is blocked, that block is removed in the same change (after human confirmation). To only lift a block, use unblock_ip."""
    return _s("allow_ip", ip=ip, dry_run=dry_run)


@mcp.tool()
def block_port(port: int, protocol: str = "tcp", src: str | None = None, dry_run: bool = False) -> dict:
    """Block inbound traffic to a TCP or UDP port, optionally only from one source. Protected management ports (SSH, MCP)
    and critical services (web) can never be blocked."""
    return _s("block_port", port=port, protocol=protocol, src=src, dry_run=dry_run)


@mcp.tool()
def allow_port(port: int, protocol: str = "tcp", src: str | None = None, dry_run: bool = False) -> dict:
    """Explicitly accept inbound traffic to a TCP or UDP port (placed before drop/limit rules)."""
    return _s("allow_port", port=port, protocol=protocol, src=src, dry_run=dry_run)


@mcp.tool()
def add_firewall_rule(action: str, protocol: str = "any", src: str | None = None, dst: str | None = None, dport: int | None = None,
                      duration_s: int | None = None, dry_run: bool = False) -> dict:
    """Add a validated firewall rule. action is ACCEPT, DROP or REJECT; protocol is tcp, udp, icmp or any; ports need tcp/udp.
    Blanket drops without any source/port are denied by policy. Prefer block_ip/block_port/set_rate_limit when they fit."""
    return _s("add_firewall_rule", action=action, protocol=protocol, src=src, dst=dst, dport=dport, duration_s=duration_s, dry_run=dry_run)


@mcp.tool()
def remove_firewall_rule(change_id: str | None = None, rule_num: int | None = None, dry_run: bool = False) -> dict:
    """Remove assistant-created rule(s), identified by the change_id that created them (or their rule number).
    Base/protective rules and rules not created by the assistant cannot be removed."""
    return _s("remove_firewall_rule", change_id=change_id, rule_num=rule_num, dry_run=dry_run)


# ----------------------------------------------------------------------------- bandwidth
@mcp.tool()
def get_bandwidth_config(interface: str = "eth0") -> dict:
    """Show the traffic-control (tc) configuration of an interface: root qdisc, classes, filters, and whether NetAssist created it."""
    return _s("get_bandwidth_config", interface=interface)


@mcp.tool()
def set_bandwidth_limit(interface: str, rate_mbit: float, classes: list[dict[str, Any]] | None = None, dry_run: bool = False) -> dict:
    """Limit EGRESS (outgoing) bandwidth on an interface to rate_mbit Mbit/s using tc. For a plain limit ("limit this server to N Mbps"), pass only
    interface and rate_mbit and leave classes out. Use classes ONLY when the administrator explicitly asks to split bandwidth between traffic types, and take
    every number from their request. Each class is {name, rate_mbit, ceil_mbit?, priority?, match:{protocol?, dport?, src?}}; 'dport' is the service port
    (matches both directions of that service). A class named 'default' catches everything else (auto-created from the remainder).
    Throughput is measured with iperf3 afterwards and the change is rolled back if the limit is not effective or connectivity breaks."""
    return _s("set_bandwidth_limit", interface=interface, rate_mbit=rate_mbit, classes=classes, dry_run=dry_run)


@mcp.tool()
def remove_bandwidth_limit(interface: str = "eth0", dry_run: bool = False) -> dict:
    """Remove the bandwidth limit that NetAssist created on an interface (never touches qdiscs created by others)."""
    return _s("remove_bandwidth_limit", interface=interface, dry_run=dry_run)


# ----------------------------------------------------------------------------- rate limiting
@mcp.tool()
def set_rate_limit(protocol: str, rate: str, dport: int | None = None, burst: int | None = None, per_source: bool = True,
                   mode: str = "packets", src: str | None = None, duration_s: int | None = None, dry_run: bool = False) -> dict:
    """Limit packets per second (mode='packets'), new TCP connections per second (mode='new_connections') or concurrent
    connections (mode='max_connections', rate = max count) for matching traffic. rate looks like '500/second'.
    per_source=true applies the limit separately to each source address (best for floods). Protected ports/hosts are refused;
    critical services have a minimum rate floor in policy. duration_s makes the limit temporary."""
    return _s("set_rate_limit", protocol=protocol, rate=rate, dport=dport, burst=burst, per_source=per_source, mode=mode,
              src=src, duration_s=duration_s, dry_run=dry_run)


@mcp.tool()
def remove_rate_limit(limit_id: str, dry_run: bool = False) -> dict:
    """Remove a rate limit by its limit_id (the change_id returned by set_rate_limit)."""
    return _s("remove_rate_limit", limit_id=limit_id, dry_run=dry_run)


@mcp.tool()
def get_rate_limits() -> dict:
    """List active rate limits with the number of packets each one has matched/dropped."""
    return _s("get_rate_limits")


# ----------------------------------------------------------------------------- monitoring
@mcp.tool()
def get_interface_stats(interface: str = "eth0", window_s: float = 2.0) -> dict:
    """Measure received/sent packets/sec and Mbit/s on an interface over a short window, plus utilisation of the (nominal) link speed."""
    return _s("get_interface_stats", interface=interface, window_s=window_s)


@mcp.tool()
def get_traffic_stats(interface: str = "eth0", window_s: float = 2.0, top_n: int = 5) -> dict:
    """Traffic composition over a short window: offered vs accepted packets/sec per protocol (TCP/UDP/ICMP), dropped pps,
    top source IPs with share, top destination ports. 'offered' arrives at the NIC; 'accepted' passes the firewall."""
    return _s("get_traffic_stats", interface=interface, window_s=window_s, top_n=top_n)


@mcp.tool()
def get_top_talkers(interface: str = "eth0", window_s: float = 2.0, top_n: int = 5) -> dict:
    """Top source IPs (packets/sec and share of traffic) and top destination ports. Main evidence tool for investigating floods."""
    return _s("get_top_talkers", interface=interface, window_s=window_s, top_n=top_n)


@mcp.tool()
def get_active_connections() -> dict:
    """Active TCP connections by state (ESTABLISHED, SYN_RECV, ...), connections per remote host, and listening ports."""
    return _s("get_active_connections")


# ----------------------------------------------------------------------------- validation
@mcp.tool()
def ping_host(host: str, count: int = 3, timeout_s: int = 2, source: str | None = None) -> dict:
    """Ping an allowed lab host (count 1-20) and report loss and RTT. 'source' runs the ping from another lab host's probe agent."""
    return _s("ping_host", host=host, count=count, timeout_s=timeout_s, source=source)


@mcp.tool()
def iperf_test(target: str, protocol: str = "tcp", duration_s: int = 3, bandwidth_mbit: float | None = None,
               reverse: bool = True, source: str | None = None) -> dict:
    """Measure throughput with iperf3 against an allowed lab server (duration 1-15 s). reverse=true measures server->client,
    the direction that egress bandwidth limits affect."""
    return _s("iperf_test", target=target, protocol=protocol, duration_s=duration_s, bandwidth_mbit=bandwidth_mbit, reverse=reverse, source=source)


@mcp.tool()
def check_port(host: str, port: int, source: str | None = None) -> dict:
    """Check that a TCP port accepts connections (as seen from a lab client)."""
    return _s("check_port", host=host, port=port, source=source)


@mcp.tool()
def run_validation_suite(profile: str = "web_server") -> dict:
    """Run a named validation profile from policy (web_server, bandwidth_check, connectivity_only): ping, port, HTTP and optional
    throughput checks with explicit thresholds. Returns pass/fail per check."""
    return _s("run_validation_suite", profile=profile)


# ----------------------------------------------------------------------------- context / policy / safety
@mcp.tool()
def get_network_context() -> dict:
    """START HERE. Interfaces, current firewall and bandwidth state, live traffic metrics vs baseline, active anomaly conditions,
    protected assets and policy limits. Call before planning any change."""
    return _s("get_network_context")


@mcp.tool()
def check_policy(tool: str, params: dict[str, Any] | None = None) -> dict:
    """Ask the rule engine whether a tool call WOULD be allowed (ALLOW / ALLOW_WITH_VALIDATION / REQUIRE_CONFIRMATION / DENY),
    without executing anything. Use it to plan and to explain refusals."""
    return _s("check_policy", tool=tool, params=params or {})


@mcp.tool()
def create_backup(label: str = "manual") -> dict:
    """Save a snapshot of the assistant's firewall chain and tc configuration."""
    return _s("create_backup", label=label)


@mcp.tool()
def list_backups() -> dict:
    """List saved snapshots."""
    return _s("list_backups")


@mcp.tool()
def restore_backup(snapshot_id: str, dry_run: bool = False) -> dict:
    """Restore a snapshot (e.g. 'snap_0003'). Requires human confirmation."""
    return _s("restore_backup", snapshot_id=snapshot_id, dry_run=dry_run)


@mcp.tool()
def rollback_change(change_id: str | None = None) -> dict:
    """Undo one change by change_id, or the most recent active change if omitted, then re-check connectivity."""
    return _s("rollback_change", change_id=change_id)


@mcp.tool()
def begin_change_window(timeout_s: int | None = None) -> dict:
    """Open a change window: everything applied until confirm_change is called is reverted automatically when the timer expires
    (dead-man switch, runs inside the server)."""
    return _s("begin_change_window", timeout_s=timeout_s)


@mcp.tool()
def confirm_change() -> dict:
    """Commit the changes made in the open change window and cancel the auto-revert timer."""
    return _s("confirm_change")


@mcp.tool()
def get_audit_log(n: int = 20, event: str | None = None) -> dict:
    """Return the last n audit events (optionally filtered by event type, e.g. 'change_applied', 'rollback', 'policy_decision')."""
    return _s("get_audit_log", n=n, event=event)


# ----------------------------------------------------------------------------- detection / playbooks
@mcp.tool()
def learn_baseline(samples: int = 5, window_s: float = 1.0) -> dict:
    """Learn the baseline of normal traffic (run during a quiet period). Detection thresholds are relative to it."""
    return _s("learn_baseline", samples=samples, window_s=window_s)


@mcp.tool()
def evaluate_conditions(window_s: float = 2.0) -> dict:
    """Evaluate the named conditions from policy (high_udp_traffic, single_source_dominates, syn_flood_like, bandwidth_above_limit)
    against live metrics and the baseline."""
    return _s("evaluate_conditions", window_s=window_s)


@mcp.tool()
def detect_anomaly(window_s: float = 2.0) -> dict:
    """Threshold-based anomaly check against the learned baseline, with human-readable reasons. Informs decisions; does not act."""
    return _s("detect_anomaly", window_s=window_s)


@mcp.tool()
def list_playbooks() -> dict:
    """List the predefined response playbooks (condition -> bounded steps -> validation profile)."""
    return _s("list_playbooks")


@mcp.tool()
def run_playbook(name: str, dry_run: bool = False) -> dict:
    """Run a predefined playbook (e.g. 'contain_udp_flood'): applies the least disruptive step first, validates, re-measures and
    escalates only if still needed. Every step is checked by the policy engine. Use dry_run=true to see what it would do."""
    return _s("run_playbook", name=name, dry_run=dry_run)


@mcp.tool()
def confirm_action(token: str, agent_secret: str) -> dict:
    """INTERNAL: executes a previewed action after agent authorization."""
    expected = file_secret()
    if expected is None:
        if get_runtime().backend.name != "fake":       # a real server never falls back to a generated secret
            logging.error("Confirmation secret file %s is missing or empty; see README 'Secrets'", secret_file())
            return {"ok": False, "error": "confirmation authorization unavailable"}
        expected = simulation_secret()
    if not matches(agent_secret, expected):
        get_runtime().audit.log("confirmation_rejected", reason="bad agent secret")
        return {"ok": False, "error": "unauthorized"}
    return _s("confirm_action", token=token)


def _reaper(interval_s: float = 30.0) -> None:
    """Temporary rules must expire on time even when nobody is calling tools."""
    while True:
        time.sleep(interval_s)
        try:
            get_runtime().services.reap_expired()
        except Exception as e:  # noqa: BLE001
            logging.getLogger("netassist").warning("expiry check failed: %s", e)


def main() -> None:
    args = sys.argv[1:]
    if args and args[0] == "--http":
        host = args[1] if len(args) > 1 else "0.0.0.0"
        port = int(args[2]) if len(args) > 2 else 8000
        rt = get_runtime()                    # at boot, not on the first call: prepare the chain and reconcile saved state with the kernel
        problem = rt.target_problem()
        if problem:
            logging.getLogger("netassist").error(problem)
        threading.Thread(target=_reaper, daemon=True).start()
        mcp.run(transport="http", host=host, port=port)
    else:
        mcp.run()


if __name__ == "__main__":
    main()
