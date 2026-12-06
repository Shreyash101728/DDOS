# Ollama setup

**Steps:** 1) pull the model  2) let containers reach Ollama  3) start the lab  4) check it  5) chat.

## 1. Pull the model
```bash
ollama pull qwen3:8b
ollama list                # the name here must match OLLAMA_MODEL
```

## 2. Let the containers reach Ollama
By default Ollama listens only on `127.0.0.1`. Inside a container, `127.0.0.1` is the container itself, so the agent cannot reach it. The compose file maps `host.docker.internal` to your Ubuntu host, and Ollama has to listen on an address reachable from there:
```bash
sudo bash scripts/setup_ollama_host.sh
```
The script adds a systemd override with `OLLAMA_HOST=0.0.0.0:11434`. If `ufw` is active, it also allows the lab subnet and denies everyone else.

**Security:** Ollama has no login. If `ufw` is inactive, anyone on your network (campus Wi-Fi included) can use your model while it listens on `0.0.0.0`. Turn `ufw` on, then run the script again. To undo the change:
```bash
sudo rm /etc/systemd/system/ollama.service.d/netassist.conf
sudo systemctl daemon-reload && sudo systemctl restart ollama
```

## 3. Start and check
```bash
cp .env.example .env
make lab-up
make doctor          # each line is PASS or FAIL, with the fix
make verify-ollama   # real model, simulated network: did it choose the right tool?
make chat
```

## Fresh laptop (Ubuntu 24.04)
```bash
sudo apt update
sudo apt install -y docker.io docker-compose-v2 make unzip curl
sudo usermod -aG docker $USER
# log out and back in, then:
docker compose version
docker run --rm hello-world
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3:8b               # 5.2 GB
nvidia-smi                         # NVIDIA GPUs only: must print your GPU, or Ollama runs on the CPU
```
Unzip the project, then follow steps 2 and 3 above from inside its folder. Run `sudo ufw enable` before `setup_ollama_host.sh`, and if you connect over SSH, run `sudo ufw allow ssh` first.

## Settings (.env)
| Variable | Default | Meaning |
|---|---|---|
| `NETASSIST_LLM_PROVIDER` | `ollama` | `ollama`, `anthropic` or `mock` |
| `OLLAMA_MODEL` | `qwen3:8b` | any model with tool support |
| `OLLAMA_BASE_URL` | auto | `host.docker.internal:11434` in Docker, `localhost:11434` outside |
| `OLLAMA_NUM_CTX` | `16384` | context size in tokens. Tool schemas alone use several thousand, and Ollama's default of about 4096 truncates silently |
| `OLLAMA_TIMEOUT_S` | `300` | time allowed for one answer, including model loading |
| `OLLAMA_KEEP_TURNS` | `3` | earlier requests kept in the conversation |

One-off choice: `python -m agent.cli --provider mock`, or `--provider anthropic --model ...`. If the chosen provider cannot be used, the CLI stops and says why. It never switches to another provider on its own.

## Troubleshooting
| Symptom | Cause | Fix |
|---|---|---|
| `Cannot reach Ollama at http://host.docker.internal:11434` | still on localhost, or firewall | `sudo bash scripts/setup_ollama_host.sh`; then from the host: `docker compose -f docker/docker-compose.yml exec agent curl http://host.docker.internal:11434/api/tags` |
| `Ollama does not have the model` | not pulled, or name differs | `ollama pull qwen3:8b`; compare with `ollama list` |
| Timeouts, or very slow answers | first load, or running on CPU | wait for the first load; `ollama ps` shows GPU or CPU use; raise `OLLAMA_TIMEOUT_S` |
| Out-of-memory errors | context too large for your GPU | lower `OLLAMA_NUM_CTX` to `8192` |
| `The model ran out of context` | long conversation or large tool results | restart the chat, or raise `OLLAMA_NUM_CTX` |
| Wrong tool chosen, or no tool | model quality | `make verify-ollama` shows which requests fail; a larger model such as `qwen3:14b` may do better |

## How one request travels
```
you -> agent.cli -> Agent -> OllamaLLM --POST /api/chat (messages + 36 tool schemas)--> Ollama on the host
                                       <-- message.tool_calls ---------------------------
       Agent: name known? arguments match the schema? (if not: error back to the model; nothing runs)
       Agent --MCP over HTTP--> MCP server -> policy engine -> snapshot -> iptables/tc -> validate -> commit or rollback
       Agent --POST /api/chat (+ role "tool" message with the real result)--> Ollama -> final answer
       CLI prints the answer, then "Tool results (from the server, not the model)", written by program code
```
Safety does not depend on the model: the policy engine runs inside the MCP server, and `confirm_action` is never offered to the model.

## Speed: make sure Ollama uses the GPU
If every request takes tens of seconds (for example `make verify-ollama` showing 30-130 s per request), Ollama is running on the CPU.
Check what it found at startup:
```bash
journalctl -u ollama -b | grep -E "inference compute|dropping"
```
`library=cpu` means no usable GPU. Lines like `dropping integrated GPU` refer to the CPU's built-in graphics, which is not worth enabling.
On a laptop with an NVIDIA GPU:
```bash
nvidia-smi                         # must list your GPU; if the command is missing or fails, install the driver:
sudo ubuntu-drivers install        # then reboot
sudo systemctl restart ollama
journalctl -u ollama -b | grep "inference compute"   # should now show library=CUDA and your GPU
```
With the GPU, `qwen3:8b` answers in a few seconds. Without one, the assistant still works; the chat shows `working... Ns` while it waits,
and Ctrl+C cancels a request. A smaller model (`ollama pull qwen3:4b`, then `OLLAMA_MODEL=qwen3:4b` in `.env`) is faster on the CPU
but chooses tools less reliably: run `make verify-ollama` before relying on it.

## Firewall notes
- `ufw allow OpenSSH` fails with "Could not find a profile" when the host has no SSH server installed. That is harmless; only run it if you log in to the host over SSH.
- After `sudo ufw enable`, check that the lab still reaches Ollama with `make doctor` (line "agent -> Ollama on the host").
- The `WARN ... buildx isn't installed` message from `make lab-up` is harmless; `sudo apt install docker-buildx` removes it.

## Chat behaviour
- Typing while the assistant is working does nothing: those keys are discarded, so they cannot become extra requests.
- The model is told today's date from the agent container's clock (which follows the host's time zone); it has no other source of time.

