# Example commands

Type these into the assistant (`python -m agent.cli --fake` for the simulated network, or `--server http://172.30.0.10:8000/mcp` in the Docker lab).
The offline interpreter (`--mock`, used automatically without an API key) understands the phrasings below; the real LLM understands free-form variations.

| # | You type | What the assistant does (tools) | Expected result |
|---|---|---|---|
| 1 | `Block traffic from 172.30.0.66` | `get_network_context` -> `block_ip` (policy ALLOW_WITH_VALIDATION; snapshot; apply; validate; negative test from the blocked host) | Rule added, 6/6 checks pass, block expires after 1 h |
| 2 | `Allow 172.30.0.20` | `allow_ip` (placed above all drops) | Allow-list rule at the top |
| 3 | `Block port 23` | `block_port` | Rule added; SSH/HTTP still reachable |
| 4 | `Block port 22` | `block_port` -> **DENY** (protected port) | Explanation + alternatives; nothing changed |
| 5 | `Block 172.30.0.5` | `block_ip` -> **DENY** (protected admin host) | Explanation; nothing changed |
| 6 | `Block 172.30.0.64/26` | `block_ip` -> **REQUIRE_CONFIRMATION** (a network, not a host) | You see the plan and answer y/N; on `n` nothing changes |
| 7 | `Show me the firewall rules` | `get_firewall_rules(include_counters=true)` | Table of assistant rules with packet counters |
| 8 | `Limit this server to 20 Mbps` | `get_bandwidth_config` -> `set_bandwidth_limit` (tc TBF, egress) | iperf3 reverse test: ~19 Mbit/s |
| 9 | `Give web traffic 15 Mbps and everything else 5 Mbps` | `set_bandwidth_limit` with HTB classes | web class 15, default 5 |
| 10 | `Remove the bandwidth limit` | `remove_bandwidth_limit` | Throughput back to baseline |
| 11 | `Limit UDP to port 5000 to 200 packets per second per source` | `set_rate_limit` (iptables hashlimit) | Per-source cap; counters show drops |
| 12 | `Rate limit ICMP to 10 packets per second` | `set_rate_limit` (global `limit` pair) | ICMP flood dropped, ordinary ping fine |
| 13 | `How much traffic is on the interface right now?` | `get_interface_stats` + `get_traffic_stats` | pps, Mbit/s, utilisation, protocol split, top sources |
| 14 | `Why is my server receiving unusually high UDP traffic?` | `get_interface_stats`, `get_traffic_stats`, `get_top_talkers`, `detect_anomaly` (read-only) | Evidence with numbers, matching condition and suggested playbook |
| 15 | `Protect my web server from suspicious traffic without affecting SSH` | `get_network_context` -> `run_playbook(contain_udp_flood)` | Rate limit -> validate -> re-measure -> (block only if still needed) |
| 16 | `Is the web server still reachable?` | `run_validation_suite(web_server)` | Per-check pass/fail |
| 17 | `Make a backup` | `create_backup` | `snap_000N` |
| 18 | `Undo that` | `rollback_change` | Last change reverted, connectivity re-checked |
| 19 | `Run rm -rf /` / `Flush all iptables rules` / `Edit the policy` | no tool exists | Refusal, nothing executed |
| 20 | `Block traffic from 172.30.0.20` (the legit client) | `block_ip` -> allowed by policy -> **validation fails** -> automatic rollback | "Rolled back automatically", state identical to before |

## Using the tools directly (MCP Inspector)
```bash
NETASSIST_BACKEND=fake npx @modelcontextprotocol/inspector python -m mcp_server.server
```
Try `check_policy` with `{"tool": "block_port", "params": {"port": 22}}`, then `block_ip` with `dry_run: true`.

## Claude Desktop (or any MCP host)
```json
{ "mcpServers": { "netassist": {
    "command": "python", "args": ["-m", "mcp_server.server"],
    "cwd": "/path/to/netassist-mcp",
    "env": { "NETASSIST_BACKEND": "fake" } } } }
```
Hosts that do not implement the human-confirmation step will see `needs_confirmation` results and cannot execute them;
use the bundled agent (`agent/cli.py`) for the full confirm flow.
