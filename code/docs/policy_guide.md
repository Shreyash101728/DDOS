# Policy guide

Policies live in `rules/` (mounted read-only in the container). The server refuses to start if any file is invalid, references an unknown
validation profile or condition, or if `default` is not `deny`.

| File | Purpose |
|---|---|
| `policy.yaml` | managed interfaces, hard limits (`max_block_prefix`, bandwidth min/max, `max_active_agent_rules`, default block duration, confirmation TTL), allowed test targets, `mode` (`enforce` / `audit_only`) |
| `protected.yaml` | protected IPs and ports (never blocked/limited; also installed as RETURN rules at the top of the chain), critical services with `never:` lists (`block`, `rate_limit_below_pps_N`) |
| `actions.yaml` | per tool: `decision`, `validation_profile`, `bounds`, `deny_if`, `confirm_if`; unknown tools are denied |
| `validation.yaml` | profiles of checks (ping, tcp, http, iperf_tcp) with thresholds; probes run FROM the listed `source` toward the server |
| `playbooks.yaml` | named measurable `conditions` and `playbooks` (condition -> bounded tool steps -> validation -> rollback) |

## Decision order (core/policy_engine.py)
1. tool not in `actions.yaml` -> DENY  2. parameters malformed or out of `bounds` -> DENY  3. any `deny_if` true -> DENY
4. critical-service `never` rules -> DENY  5. rule-count limit -> DENY  6. identical rule exists -> no-op; contradicting rule -> CONFIRM
7. any `confirm_if` true -> REQUIRE_CONFIRMATION  8. otherwise the tool's default decision.

## Conditions you can use in `deny_if` / `confirm_if`
`target_in_protected_ips`, `prefix_shorter_than_max_block_prefix`, `target_is_own_interface_address`, `port_in_protected_ports_and_action_is_drop`,
`action_is_drop_and_no_source_and_no_port`, `interface_not_managed`, `classes_exceed_parent_rate`, `applies_to_protected_port`, `applies_to_protected_ip`,
`applies_to_critical_service`, `protocol_is_icmp_and_action_is_drop`, and with arguments: `prefix_length_below: N`, `blocklist_size_above: N`, `rate_below_mbit: N`.
New conditions are added in code (`PolicyEngine._cond`) — policy text can never execute anything. Unknown names raise an error instead of being ignored.

## Detector conditions (playbooks.yaml)
`when: {metric, operator, value | value_expr: 'baseline.<metric> * k', min_value, sustained_s, min_value_metric}`. `value_expr` is parsed by a strict regex, never `eval`'d.
Metrics: `udp_pps tcp_pps icmp_pps total_pps` (accepted, after the firewall), `offered_pps`, `top_source_share_pct`, `syn_recv_connections`, `interface_rx_mbit`, `interface_tx_mbit`.

## Tuning examples
- Allow blocking /16 networks with confirmation: raise nothing, set `max_block_prefix: 16` and keep `prefix_length_below: 32` in `confirm_if`.
- Trial a new policy safely: set `mode: audit_only` (denials are logged but not enforced) — never in production.
- Make web rate limits stricter/looser: edit `critical_services.web.never` (`rate_limit_below_pps_100`).
