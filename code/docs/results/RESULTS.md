# Results

All results below were measured on the target laptop (Ubuntu 24.04, Docker 29.1.3, Compose 2.40.3), on 5 November 2026.

## Test suites
| Command | Result | What it covers |
|---|---|---|
| `make doctor` | 10/10 | Containers, NET_ADMIN, namespace, services, MCP, Ollama connection, model |
| `make verify-ollama` | 10/10 | `qwen3:8b` choosing tools from plain English, on a simulated network |
| `make lab-e2e` | 14 passed | Real bandwidth, firewall, rollback and monitoring over MCP |
| `make lab-test` | 10 passed | Real `iptables` and `tc` commands inside the server container |

`make verify-ollama` first reported 9/9 with an invented `classes` argument that the check missed. The check, the tool description and the prompt were then fixed. The 10/10 is from the stricter check.

## Bandwidth enforcement
| Check | Result |
|---|---|
| `Limit this server to 20 Mbps` through `qwen3:8b` | Kernel: `tbf rate 20 Mbit/s`; measured 19.19 Mbit/s (65,604.86 before) |
| `tc qdisc show dev eth0` while the limit was active | `qdisc tbf 8008: root refcnt 25 rate 20Mbit burst 25Kb lat 400ms` |
| After `docker compose restart server` | `qdisc noqueue`, and NetAssist reported the limit as not enforced |
| `Remove the bandwidth limit` | Validation 6/6; measured 65,593.84 Mbit/s |

The model explained the restart result as "drift or a failure to apply". The real cause was the restart.

## Firewall and policy
| Request | Result |
|---|---|
| `Block traffic from 172.30.0.66` | Applied; the rule counted 2 dropped test packets; validation 6/6 |
| `Unblock 172.30.0.66` | Applied; the host was reachable again; validation 6/6 |
| `Block port 22` | Refused by policy |

## DDoS demo: clean measurements (`ddos_lab_*`)
Real traffic, using the offline interpreter rather than the LLM.

| Measurement | Happy | Safety |
|---|---|---|
| Accepted UDP before (pkt/s) | 59,244 | 59,681 |
| Accepted UDP after (pkt/s) | 502 | 502 |
| Offered after (pkt/s) | 60,102 | 60,218 |
| Dropped after (pkt/s) | 59,731 | 60,105 |
| HTTP during / after (ms) | 0.74 / 0.70 | 0.68 / 0.77 |

- **Safety:** blocking protected host `172.30.0.5` was refused.
- **Rollback:** blocking the legitimate client failed validation and was undone in 40.6 ms, with the state verified identical.

## DDoS demo: real model (`qwen3/`)
| Variant | What `qwen3:8b` did | Result |
|---|---|---|
| Happy | Ran `contain_udp_flood` | The playbook measured UDP falling from 59,940 to 499 pkt/s |
| Safety: protected host | Tried to block `172.30.0.5` | Refused by policy |
| Safety: protect request | Proposed a rate limit and asked for approval | Nothing applied; the flood continued at about 60,000 pkt/s |
| Rollback | Blocked the legitimate client | Validation failed; rolled back with the state verified identical (34.2 ms) |

The `qwen3` chart was not kept; its data is in `qwen3/ddos_lab_timeseries.csv`. In that run's `rollback` variant, the first three "normal" rows contain leftover flood traffic from `safety`.

## How to read these results
- The rate limit cut accepted UDP by about 99.2%.
- The flood never overloaded the laptop: HTTP stayed near 0.7 ms throughout. This shows filtering accuracy, not recovered performance.
- The first HTTP request after each lab start took 28-34 ms; later variants took about 0.7 ms. Use about 0.7 ms as the normal baseline.
- `t_detect_s` of about 21 s reflects the demo's wait for 5 positive checks in a row, about 4 s each. `t_mitigate_s_wall` covers the whole command, including validation.
- There was one flood source, so this is closer to a DoS than a DDoS. The escalation variant was run on 6 November 2026; rate limiting contained the flood, but source-blocking escalation was not triggered.
- `qwen3:8b` applied the protect request in one of two runs. Two runs are too few to claim a success rate.

`ddos_fake_*` files are from the simulated network and are not real measurements. `evidence/audit_log_laptop.jsonl` is the server's audit log from the laptop.

## Additional live Docker runs — 6 November 2026 (superseded)

> Superseded by "Final live run" below. In these runs the "after" figures for some variants were taken after the 60 s lab flood had
> already ended, and escalation did not trigger. The demo now re-sends the flood before measuring.

These measurements were collected in the real Docker lab using the offline
interpreter (`--mock`). The network traffic and mitigation were real; the
LLM interpretation was bypassed.

### Escalation variant

| Measurement | Result |
|---|---:|
| Flood offered peak | 62,150 PPS |
| UDP accepted before mitigation | 62,064 PPS |
| UDP accepted after mitigation | 498 PPS |
| UDP dropped after mitigation | 61,832 PPS |
| Detection time | 20.8 s |
| Mitigation wall time | 30.34 s |
| HTTP during flood | Working |
| HTTP after mitigation | Working |
| SSH after mitigation | Working |
| Final validation | Passed |
| Recovery | Yes |
| Blocked sources | None |
| Confirmations requested | 0 |

**Note:** Rate limiting successfully contained the flood. Escalation to
source blocking was not triggered in this run.

### Safety variant

| Measurement | Result |
|---|---:|
| Flood offered peak | 60,512 PPS |
| UDP accepted before mitigation | 60,252 PPS |
| UDP accepted after mitigation | 499 PPS |
| UDP dropped after mitigation | 59,917 PPS |
| Protected host blocked | No |
| HTTP during flood | Working |
| HTTP after mitigation | Working |
| SSH after mitigation | Working |
| Final validation | Passed |
| Recovery | Yes |

The protected host was not blocked. The live output did not include the
policy-denial explanation; protected-port denial was separately verified
by automated tests.

### Rollback variant

| Measurement | Result |
|---|---|
| Rollback triggered | Yes |
| Previous state restored identically | Yes |
| Rollback time | 26.5 ms |
| HTTP after rollback | Working |
| Final validation | Passed |

### Interpretation

- The escalation run reduced accepted UDP traffic from 62,064 to 498 PPS.
- The safety run reduced accepted UDP traffic from 60,252 to 499 PPS.
- HTTP and SSH remained functional in both flood demonstrations.
- The rollback run restored the previous state and verified that it was identical.
- Source-blocking escalation and its confirmation workflow still need a
  successful live demonstration.

## Changes after these runs (6 November 2026)
- Escalating a playbook to `block_ip` now always asks a human first. A live run at 10:20 IST (audit log, `chg_20261106_0077`/`0078`)
  blocked `172.30.0.66` without asking, because it ran before this change.
- `contain_udp_flood` keeps its 500 pkt/s per-source limit, so the numbers above remain valid for it. Escalation is demonstrated with the
  new `contain_udp_flood_strict` playbook (3000 pkt/s first, then an approved block). `make demo-lab` now includes the `escalation`
  variant and asks you to approve the block. Its results are in the next section.

## Final live run — 6 November 2026 (`make demo-lab`)

Real Docker lab, real traffic, offline interpreter (`--mock`) for the natural-language step. One source (`172.30.0.66`) sent about
60,000 pkt/s of UDP. Every variant learned a quiet baseline first (UDP 0 pkt/s), and every "after" figure was measured while the flood
was being sent again with the mitigation in place (`after_measured_under_flood = True`).

| Measurement | Happy | Escalation | Safety |
|---|---:|---:|---:|
| Playbook | `contain_udp_flood` | `contain_udp_flood_strict` | `contain_udp_flood` |
| Detection time | 20.8 s | 20.8 s | 20.8 s |
| Accepted UDP before (pkt/s) | 59,856 | 60,178 | 59,759 |
| Offered after (pkt/s) | 60,040 | 60,205 | 60,235 |
| Accepted UDP after (pkt/s) | 501 | 0 | 503 |
| Dropped after (pkt/s) | 59,557 | 60,177 | 59,733 |
| Reduction of accepted UDP | 99.2% | 100% | 99.2% |
| Blocked sources | none | `172.30.0.66/32` | none |
| Human approvals asked / given | 0 / 0 | 1 / 1 | 0 / 0 |
| Mitigation wall time (incl. validation) | 30.4 s | 51.4 s (incl. approval) | 30.4 s |
| HTTP after (ms) | 0.41 | 0.32 | 0.47 |
| HTTP and SSH working after | yes | yes | yes |
| Final validation | passed | passed | passed |

- **Escalation:** the 3,000 pkt/s per-source limit left the flood above the 2,000 pkt/s threshold, so the playbook proposed blocking
  `172.30.0.66` and waited. Nothing was blocked until the administrator typed `y`. After approval the source was dropped completely
  while legitimate HTTP and SSH kept working.
- **Safety:** blocking the protected host `172.30.0.5` was refused by policy; the flood was then contained by the rate limit.
- **Rollback:** blocking the legitimate client `172.30.0.20` failed validation and was undone automatically in **17.2 ms**, with the
  state verified identical; final validation passed.
- The first HTTP request after a lab start took about 20 ms; later requests took 0.3-0.7 ms. HTTP stayed fast during the flood, so these
  runs show filtering accuracy rather than recovered performance: a single 60,000 pkt/s source did not overload the laptop.

## Other results on 6 November 2026
| Check | Result |
|---|---|
| `make test-docker` (offline suite in the agent container) | 313 passed, 27 deselected |
| `make doctor` | 10/10 |
| `make verify-ollama` (`qwen3:8b`, CPU) | 10/10, 19-129 s per request |
| Ollama after installing the NVIDIA driver | runs on the GPU; requests take seconds instead of tens of seconds |

