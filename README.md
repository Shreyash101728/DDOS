# Intelligent Network Configuration Assistant

**Course:** CS331

**Team ID:** T015

**Project ID:** 5

**Project Title:** Intelligent Network Configuration Assistant using MCP and Rule-Based Automation

| Roll number | Team member |
|---|---|
| 24110174 | Kshitij Srivastava |
| 24110369 | Tejas Prasad |
| 24110178 | Kushal Kumar |
| 24110388 | Vishaw Raj Meena |
| 24110334 | Pandit Shreyash |

---

## NetAssist-MCP

An assistant that lets a network administrator configure a Linux server in plain language
(*"Limit this server to 20 Mbps"*, *"Block traffic from 172.30.0.66"*, *"Protect my web server from suspicious traffic without affecting SSH"*).
An LLM understands the request; a **deterministic rule engine** (YAML policies) decides what is permitted; an **MCP server** exposes a fixed set of safe tools;
`iptables` and `tc` do the work; `ping`/`iperf3`/counters **validate** the result; anything that breaks connectivity is **rolled back automatically**.

```
admin -> Agent(LLM + MCP client) --MCP--> MCP server -> rule engine -> snapshot -> iptables / tc -> validate -> commit | rollback
                                                          (rules/*.yaml)                          (ping, iperf3, ports, counters)
```
The LLM never gets a shell. It can only call the 36 typed tools; every changing tool is checked by the rule engine **inside the server**,
so safety does not depend on the LLM behaving. Full design: see the project documentation (architecture, MCP tools, policy system, roadmap, tests, metrics).

**LLM providers:** Ollama with `qwen3:8b` (default, free, local), Anthropic (optional), or the offline interpreter (`mock`). Choose with `NETASSIST_LLM_PROVIDER` or `--provider`. Setup: [code/docs/ollama_setup.md](code/docs/ollama_setup.md). What changed in this revision: [code/docs/fix_report.md](code/docs/fix_report.md). Measured results: [code/docs/results/RESULTS.md](code/docs/results/RESULTS.md).

## What is verified, and what is not (please read)

| | Status |
|---|---|
| Policy, transactions, rollback, playbooks, agent loop, Ollama client, malformed-call handling, CLI | **Tested** with `make test`, on a simulated kernel and a scripted Ollama |
| Real `iptables`, `tc`, `iperf3`, `conntrack`, traffic generation, MCP over HTTP, restart behaviour | **Tested on a real Linux kernel** in a network-namespace lab with the same addresses as the Docker lab (`tests/lab/netns_lab.sh`, `tests/integration/test_lab_e2e.py`) |
| The Docker lab | **Tested on the target laptop** (Ubuntu 24.04, Docker 29.1.3, Compose 2.40.3): `make doctor` 10/10, `make lab-e2e` 14 passed, `make lab-test` 10 passed |
| How well `qwen3:8b` picks tools | `make verify-ollama` 10/10 on the target laptop (see `docs/fix_report.md`). A small model can still choose wrongly, so read the tool line the CLI prints |
| DDoS numbers in `docs/results/ddos_fake_*` | From the **simulation** (rates are modelled, not measured) |
| DDoS numbers in `docs/results/ddos_lab_*` and `docs/results/qwen3/` | **Measured** with real traffic in the Docker lab |

## Results at a glance
Measured on the target laptop on 5 November 2026. Full details: [code/docs/results/RESULTS.md](code/docs/results/RESULTS.md).

| Check | Result |
|---|---|
| `make test` (simulated kernel, scripted Ollama) | 297 passed |
| `make doctor` / `make verify-ollama` | 10/10 / 10/10 |
| `make lab-e2e` / `make lab-test` (real kernel) | 14 passed / 10 passed |
| "Limit this server to 20 Mbps" via `qwen3:8b` | Kernel `tbf rate 20Mbit`; measured 19.19 Mbit/s |
| "Block traffic from 172.30.0.66" | Applied, packets dropped, validation 6/6; unblock restored reachability |
| "Block port 22" | Refused by policy |
| UDP flood containment (`contain_udp_flood`) | Accepted UDP cut by about 99.2% (≈59,000 → ≈500 pkt/s); HTTP stayed near 0.7 ms |
| Blocking the legitimate client | Validation failed; rolled back automatically in 34–41 ms, state verified identical |

## Quick start
Step-by-step install from a fresh Ubuntu machine (Docker, Ollama, secrets, lab): **[setup/SETUP.md](setup/SETUP.md)**. Requires Python 3.11+.

All commands below are run from inside the `code/` folder (`cd code`).

### A. Real kernel in the Docker lab, with Ollama (Ubuntu host)
**Secrets (once).** The server needs an SSH public key for its `admin` user, and the agent and server share a secret that lets the
agent program (never the LLM) execute an action after you type `y`. `make lab-up` refuses to start without them, because Docker would
otherwise create empty folders in their place:
```bash
mkdir -p ~/netassist-secrets
[ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519
cp ~/.ssh/id_ed25519.pub ~/netassist-secrets/authorized_keys
openssl rand -hex 32 > ~/netassist-secrets/confirm_secret && chmod 600 ~/netassist-secrets/confirm_secret
```
Then:
```bash
ollama pull qwen3:8b
sudo bash scripts/setup_ollama_host.sh     # lets the containers reach Ollama; see docs/ollama_setup.md
cp .env.example .env
make lab-up                                # server .10, client .20, trafficgen .66, agent .5 on a private bridge
make doctor                                # checks containers, capabilities, MCP and Ollama
make verify-ollama                         # real model, simulated network
make chat                                  # the assistant (Ctrl+C cancels a running request; 'exit' or Ctrl+C at the prompt quits)
make lab-e2e                               # 14 real-kernel checks over MCP (bandwidth, firewall, monitoring)
make lab-test                              # 10 wrapper tests inside the server container (these clear assistant rules)
make demo-lab                              # DDoS use case with real traffic; asks you to approve the escalation block; writes docs/results/ddos_lab_*
make lab-down
```
The lab never touches your host network: `NET_ADMIN` is granted only to the server container, inside its own network namespace.
After changing code, run `make lab-up` again: the code is baked into the images, and it rebuilds them.
Each request to `qwen3:8b` takes 20-130 s if Ollama runs on the CPU; see "Speed" in [code/docs/ollama_setup.md](code/docs/ollama_setup.md).
If `iptables` fails with "can't initialize iptables table" your host kernel lacks the needed netfilter modules (`xt_hashlimit`, `xt_connlimit`, `xt_conntrack`). Load them on the host with `modprobe`, or switch the image to `iptables-legacy`.

### B. No root, no Docker (simulated network)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
make test            # no root or Docker needed
make cli-fake        # interactive assistant on the simulated lab, offline interpreter
python -m agent.cli --fake --provider ollama    # same simulated lab, real model on localhost
make demo            # 4-variant DDoS demo -> docs/results/ddos_fake_*
```
Simulated runs keep their files in `state/fake` and `logs/fake`, away from the real server's.

### C. Any MCP host
`python -m mcp_server.server` (stdio) or `python -m mcp_server.server --http 0.0.0.0 8000`. See [code/examples/example_commands.md](code/examples/example_commands.md) for Claude Desktop / MCP Inspector configs.

## Layout
Repository:
```
AI_used/     AI tools and prompts used
code/        the project (layout below)
ppt/         presentation
report/      final report (PDF)
setup/       SETUP.md, full install guide
```
Inside `code/`:
```
mcp_server/server.py     FastMCP server: 36 tools + hidden confirm_action (thin wrappers)
core/services.py         all tool logic: validate -> policy -> confirm/dry-run -> transaction -> audit; playbook runner
core/policy_engine.py    rule engine (ALLOW / ALLOW_WITH_VALIDATION / REQUIRE_CONFIRMATION / DENY); conditions are code, YAML only names them
core/transaction.py      snapshot -> apply -> validate -> commit|rollback; change window (auto-revert dead-man switch)
core/state.py            change ledger (inverse operations) + checksummed snapshots
core/backend.py          the ONLY place that spawns processes (allowlisted binaries, shell=False, timeouts) + the simulated kernel
firewall/ traffic_control/   iptables (dedicated NETASSIST chain, tagged rules) and tc (TBF/HTB) wrappers + validated models
monitoring/              interface/traffic/connection metrics, baseline, threshold detector (no ML)
validation/              ping/iperf3/tcp/http probes, probe-agent client, profile runner
agent/                   LLM tool-use loop, MCP client, CLI, offline interpreter (MockLLM), human confirmation
rules/                   policy.yaml protected.yaml actions.yaml validation.yaml playbooks.yaml
scripts/                 ddos_demo.py, gen_flood_lab.py (lab-only, guarded), probe_agent.py, lab_*.sh, reset_state.sh
docker/                  lab compose + Dockerfiles      tests/  unit | integration | e2e | real-kernel
docs/                    architecture.md, ollama_setup.md, fix_report.md, policy_guide.md, results/
examples/                example commands + sample transcripts
```

## Safety model in 8 lines
1. No shell/command tool exists; subprocess calls only in `core/backend.py` (allowlist, argument lists).
2. All inputs are typed and validated (`ipaddress`, enums, ranges) before anything else.
3. Default-deny policy; protected hosts/ports/critical services can never be blocked or starved; base rules at the top of the chain shield them even from future rules.
4. Wide or risky actions need a **human yes**, enforced by the agent program (token never shown to the LLM; the tool argument `confirmed` does not exist).
5. Every change: snapshot first (no snapshot → no change), validate after, automatic rollback verified against the snapshot.
6. Blocks are temporary by default; change windows auto-revert if not confirmed.
7. Only rules tagged `netassist:<id>` are ever removed; foreign qdiscs/rules are never overwritten.
8. Policy files are read-only to the assistant and malformed policy prevents startup.

## Known limitations
- IPv4 only; inbound filtering only (INPUT); `tc` shapes **egress** (ingress policing via `ifb` is future work).
- Docker veth links have no real speed: `NETASSIST_LINK_MBIT` is a nominal value for utilisation figures.
- Per-source statistics in real mode need root with NET_RAW (otherwise protocol totals still come from `/proc/net/snmp`). `accepted` counters are for the whole namespace, so they include loopback traffic, and TCP segments can exceed interface packets because of segmentation offload.
- Firewall rules and qdiscs do not survive a container restart. They are reported as lost at startup and are not reapplied automatically.
- `set_bandwidth_limit` shapes egress (server to client) only.
- A blocked host can still reach protected ports (22, 8000), by design: protected rules come first.
- The confirmation token is trusted between the agent and the server process; for production use an out-of-band approval channel.
- LLM behaviour is non-deterministic; the deterministic test suite uses the offline interpreter, and safety is enforced server-side regardless.
