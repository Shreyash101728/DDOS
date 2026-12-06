# Fix report: Ollama integration and enforcement fixes

## Test results
Run from a clean unzip of this package:

| Suite | Runs on | Result |
|---|---|---|
| `make test` (the original 158 tests plus the new ones) | simulated kernel, scripted Ollama | **297 passed**, 1 skipped (the lab module, which needs a running lab), 12 deselected (10 real-kernel, 2 real-LLM) |
| `tests/integration/test_lab_e2e.py` | real kernel, real MCP over HTTP, real iperf3 and floods | **14 passed** |
| `tests/integration/test_lab_real.py` (existing; never run before) | real kernel | **10 passed** |

The real-kernel runs used `tests/lab/netns_lab.sh`, which builds the lab from network namespaces with the same addresses and interface names as Docker.

**Run on the target laptop (Docker 29.1.3, Compose 2.40.3, Ollama with `qwen3:8b`):** `make doctor` 10/10; `make lab-e2e` 14 passed in the real Docker lab.

**Real model:** the first `make verify-ollama` reported 9/9, but that overstated it. For "Limit this server to 20 Mbps" the model copied the `web: 15, default: 5` example from the tool description, and the check only looked at the rate and interface. The description, the system prompt and the check are now fixed, and a split-bandwidth request was added. A small model can still choose wrongly: the policy engine limits the damage, but read the tool line the CLI prints. Rerun `make verify-ollama` after any model or prompt change.

**All measured results from the laptop, including the DDoS demo and restart test:** [results/RESULTS.md](results/RESULTS.md).

## Root causes and fixes

### 1. Bandwidth: "20 Mbit/s, managed: Yes" while the kernel had `noqueue`
**Evidence (`logs/audit.jsonl`):** `chg_20261105_0004` was applied and passed a real validation (5.1 s). A new `startup` event followed about 2.5 hours later. `chg_0001` and `chg_0002` came from `backend: fake`, with validations of 0.6 to 1.2 ms. Reproduced on a real kernel.

| Root cause | Fix |
|---|---|
| Qdiscs live in the network namespace, which a container restart destroys. `state/` is a bind mount and survives. | At startup the server compares saved state with the kernel. Entries with no kernel counterpart become `lost`, and the output says so. |
| `get_bandwidth_config` reported `ours` and `configured` from the file alone. | It reads the kernel: `enforced`, `drift`, `kernel`. `ours` needs both the saved entry and a match. |
| `--fake` runs wrote into the same `state/` and `logs/` as the real server. | Simulated runs use `state/fake` and `logs/fake`. |
| Exit code 0 from `tc` counted as applied. | `set_limit`, `clear` and `restore` read the qdisc back. |
| Validation did not check the kernel. | New checks: the qdisc and rate are in the kernel, and test traffic went through it (`Sent` bytes). The result gains an `enforcement` block with the measured rate before and after. |
| Rollback's "identical" compared only files. | The comparison now includes the kernel's qdisc and rate. |

**Namespace:** the correct namespace is the server container's, on `eth0` holding `172.30.0.10`. Changes are now refused anywhere else. A plain `agent.cli` in the agent container previously started its own server in the wrong namespace; `NETASSIST_MCP_URL` now points it at the lab. **Capabilities:** `NET_ADMIN` and `NET_RAW` on the server were already correct.

### 2. Firewall
| Finding | Fix |
|---|---|
| Blocking a host did not stop a stream it had already opened: it kept running at 8.4 Gbit/s. Deleting conntrack entries does not help, because the server's next ACK recreates them in the reverse direction and the established rule lets the stream through. | Blocks sit above the established rule and use `--ctdir ORIGINAL`. Flows the host opened are dropped; replies to probes the server asks for still pass, so the negative test stays real. Measured: a running stream fell from about 8,000 Mbit/s to 0 once the rule was in place. |
| Rate limits did not affect UDP flows the server answers: `iperf3 -u` got 20 Mbit/s and 0% loss through a 100 pkt/s limit. | The established rule now covers TCP only (plus a separate `RELATED` rule). |
| There was no way to unblock. `allow_ip` left the DROP in place beside a new ACCEPT. | New `unblock_ip` tool. `allow_ip` still needs human confirmation on a conflict, as before, and then removes the block in the same change. Undo restores both rules. |
| A block placed after a global rate limit could be bypassed through the limit's ACCEPT half. | Chain layout: protected, allow-list, blocks, established, everything else. Snapshots keep this order. |
| The negative test could pass without proof that our rule did the dropping. | On a real kernel the rule's packet counter must increase. |
| Temporary rules expired only when another tool was called. | The server checks every 30 s. |
| Reading rules failed with an error when the chain was missing. | A missing chain now reads as no rules. |

**Duplicate prevention already worked** and is unchanged, now with tests. **Interference with traffic tests:** a block on `172.30.0.66` does stop tests from that host, which is correct, and results now say so (`firewall_note`, `blocked: true`). Validation uses the client (`.20`), so it is unaffected.

**Policy:** no existing rule was weakened. `rules/actions.yaml` gains one entry for `unblock_ip`, with validation. The policy hash changes for that reason.

### 3. Monitoring (measured at 5,000 and 30,000 pkt/s)
| Sent by the generator | Reading | Before | After |
|---|---|---|---|
| 5,000 pkt/s | offered | 6,350 | 4,987 |
| 5,000 pkt/s | accepted UDP | 0 | 4,987 |
| 5,000 pkt/s | top source | 2,787 | 4,987 |
| 30,000 pkt/s | offered | 30,300 | 30,044 |
| 30,000 pkt/s | accepted UDP | 0 | 30,044 |
| 30,000 pkt/s | top source | 3,221 | 30,044 |

| Root cause | Fix |
|---|---|
| Rates were divided by the requested window, while `scapy` took about 2 s to import inside it. | Rates use real elapsed time. |
| `scapy` dissected each packet in Python and missed about 90% at high rates. | A small `AF_PACKET` reader parses headers only and scales to the exact interface count. `capture_ratio` is reported. `scapy` is no longer needed. |
| Accepted UDP counted only `InDatagrams`, so a flood to a closed port read as 0 and the detector could not see it. | It also counts `NoPorts` and `InErrors`. |
| Zero traffic looked like a fault. | Results include `idle` and say that zeros are correct. |

Egress shaping drops are now reported separately (`egress.dropped_pps`).

### 4. Mock interpreter and renderer
Your `Show bandwidth configuration` fix is kept. Same class of problem found and fixed:
- **`List backups` created a backup.** Read-only patterns now run first.
- Not recognized before: rate limits, connections, audit log, playbooks, network status, ping, port check, throughput test, "what is blocked".
- Many tools rendered as a bare `OK.` Every read-only tool now has real output, and a test enforces it.

### 5. Docker
| Finding | Fix |
|---|---|
| `make lab-test` could not run: the server image had no `pytest`. | Added. |
| `.dockerignore` did not exclude `venv/`, so it was copied into every image. | Excluded. |
| No route to Ollama on the host. | `extra_hosts` plus `scripts/setup_ollama_host.sh`. |
| Containers stayed down after a crash. | `restart: unless-stopped`. |
| Startup work waited for the first tool call. | Done at boot. |
| A dead MCP server could leave a call hanging. | Detected within seconds; the client reconnects. The call is not retried automatically, since it may already have taken effect. |

## Ollama design
- **Native `/api/chat`, not the OpenAI-compatible endpoint:** it accepts `options.num_ctx`. Ollama's default context of about 4096 tokens truncates silently, and 36 tool schemas plus the system prompt would be cut.
- **Repairs:** arguments sent as a JSON string, tool calls written as text (`<tool_call>`, fenced, bare JSON), `<think>` text. Only names of real tools count.
- **Every call is checked against the schema in `agent/agent.py`.** Unknown tools, invented or missing parameters and bad types go back to the model as errors, and nothing runs. Unambiguous slips such as `"20"` for a number are converted. Three bad calls end the turn; so does a repeating loop.
- **The model cannot misreport.** After its answer the CLI prints what the tools really did, written by program code. If no tool ran but the answer claims a change, a note says nothing changed.
- **Failures** (connection, timeout, missing model, no tool support, truncation) give a specific message and never a traceback. If the LLM fails mid-request, the output lists the steps that already ran.
- Anthropic and mock remain available, and all three share one interface. There is no silent fallback.

## Changes to existing tests
- `test_tool_catalog...`: tool count 35 to 36 (`unblock_ip`).
- `test_base_rules_installed_and_parsed`: follows the new chain layout, and also passes when a live server has already installed its full rule list.

## Files
**New:** `agent/ollama_llm.py`, `agent/providers.py`, `scripts/setup_ollama_host.sh`, `scripts/lab_doctor.sh`, `scripts/verify_ollama.py`, `docs/ollama_setup.md`, `docs/fix_report.md`, `tests/lab/netns_lab.sh`, `tests/lab/fake_ollama.py`, `tests/unit/test_ollama_llm.py`, `tests/e2e/test_ollama_agent.py`, `tests/e2e/test_cli.py`, `tests/integration/test_fixes_sim.py`, `tests/integration/test_lab_e2e.py`.

**Modified:** `agent/agent.py`, `agent/cli.py`, `agent/llm.py`, `agent/mcp_client.py`, `agent/mock_llm.py`, `agent/render.py`, `agent/prompts/system_prompt.md`, `core/backend.py`, `core/config.py`, `core/runtime.py`, `core/services.py`, `core/transaction.py`, `firewall/iptables_wrapper.py`, `firewall/models.py`, `mcp_server/server.py`, `monitoring/metrics.py`, `traffic_control/tc_wrapper.py`, `validation/suite.py`, `rules/actions.yaml`, `scripts/ddos_demo.py`, `scripts/lab_up.sh`, `scripts/reset_state.sh`, `docker/docker-compose.yml`, `docker/Dockerfile.agent`, `docker/Dockerfile.server`, `docker/requirements.docker.txt`, `.dockerignore`, `.gitignore`, `.env.example`, `Makefile`, `pyproject.toml`, `requirements.txt`, `README.md`, `docs/architecture.md`, `docs/final_report.md`, `docs/test_report.md`, `tests/e2e/test_agent_mcp.py`, `tests/integration/test_lab_real.py`.

## Known limitations
- Rules and limits do not come back after a container restart. They are reported as lost; reapply them if you still want them. Automatic reapply was left out on purpose, since a change should not silently return after a reboot without validation.
- `accepted` counters cover the whole namespace, loopback included. TCP segment counts can exceed interface packets because of segmentation offload.
- Shaping is egress only. IPv4 only.
- A blocked host can still reach protected ports (22, 8000), by design.
