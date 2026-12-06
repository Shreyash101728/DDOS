# Architecture (as built)

```
agent/cli.py -> agent/agent.py (LLM loop, human confirmation) -> agent/mcp_client.py
                                         | MCP (stdio or streamable HTTP)
mcp_server/server.py  (36 LLM-visible tools + confirm_action)  -> core/services.py.call()   [audit + timing]
                                         |
   typed models (firewall/models.py, traffic_control/models.py) -> core/policy_engine.py (rules/*.yaml)
                                         |  DENY -> structured refusal | CONFIRM -> token + dry-run preview | ALLOW*
                                         v
   core/transaction.py:  snapshot (core/state.py) -> apply (firewall/iptables_wrapper.py | traffic_control/tc_wrapper.py)
                         -> validate (validation/suite.py -> prober -> client probe agent) -> commit | rollback (ledger inverse ops, verified)
                                         |
   core/backend.py:  RealBackend (subprocess allowlist, /proc, AF_PACKET header reader)   |   FakeBackend (simulated kernel for tests/demos)
```
Component responsibilities, request flows and the test matrix are described in the project documentation document that accompanies this repository.

## Deviations from the original design document (and why)
| Design | As built | Reason |
|---|---|---|
| `block_ip(ip, direction, ...)` | inbound only (`direction` removed) | the assistant manages one dedicated INPUT chain; outbound filtering is future work |
| `ClassMatch.dport` | matches both source and destination port with two u32 filters | server egress carries the service port as the *source* port |
| rate-limit rules via `-j ACCEPT` | `-j RETURN` (global limit pair) and per-source `hashlimit --hashlimit-above ... -j DROP` | keeps later INPUT rules effective; single rule per source limit |
| restore via `iptables-restore --noflush` | flush assistant rules and re-append `-A` lines from the snapshot | works identically on legacy/nft backends and touches only our chain |
| validation from the server | probes run from client hosts via a small probe agent | a server-local test would not traverse the INPUT rules for client traffic |
| detector tool | `detect_anomaly` is threshold/baseline based (no ML) | ML is optional and kept out of the core |
| playbook flow-4 rate limit of TCP/80 at 50/s | refused by `critical_services.web.never` (floor 100 pps) | the policy protects the web service from being starved |
