#!/usr/bin/env bash
# Checks the lab end to end and says what is wrong. Run on the host from the project folder, after `make lab-up`.
cd "$(dirname "$0")/.."
C="docker compose -f docker/docker-compose.yml"
fails=0
check() { local name="$1"; shift; if out=$("$@" 2>&1); then echo "PASS  $name"; else echo "FAIL  $name"; echo "      $(echo "$out" | tail -2 | tr '\n' ' ')"; fails=$((fails+1)); fi; }

MODEL=$(grep -E '^OLLAMA_MODEL=' .env 2>/dev/null | cut -d= -f2); MODEL=${MODEL:-qwen3:8b}
check "containers running"                    bash -c "[ \$($C ps --status running -q | wc -l) -eq 4 ]"
check "server: iptables usable (NET_ADMIN)"   $C exec -T server iptables -S NETASSIST
check "server: can change tc (NET_ADMIN)"     $C exec -T server bash -c 'tc qdisc add dev lo root tbf rate 1gbit burst 1mb latency 1ms && tc qdisc del dev lo root'
check "server: eth0 is 172.30.0.10"           $C exec -T server bash -c 'ip -4 addr show eth0 | grep -q 172.30.0.10'
check "server: nginx, ssh, iperf3 listening"  $C exec -T server bash -c 'for p in 80 22 5201 8000; do (exec 3<>/dev/tcp/127.0.0.1/$p) || exit 1; done'
check "client: probe agent answers"           $C exec -T agent python -c "import urllib.request as u;u.urlopen('http://172.30.0.20:9000/health',timeout=3)"
check "trafficgen: probe agent answers"       $C exec -T agent python -c "import urllib.request as u;u.urlopen('http://172.30.0.66:9000/health',timeout=3)"
check "agent -> MCP server: tools listed"     $C exec -T agent python -c "
import asyncio
from fastmcp import Client
async def m():
    async with Client('http://172.30.0.10:8000/mcp') as c:
        assert len(await c.list_tools()) == 37
asyncio.run(m())"
check "agent -> Ollama on the host"           $C exec -T agent curl -fsS -m 5 http://host.docker.internal:11434/api/tags
check "Ollama has model $MODEL"               $C exec -T agent python -c "
import asyncio
from agent.ollama_llm import OllamaLLM
asyncio.run(OllamaLLM(model='$MODEL').preflight())"
echo
if [ "$fails" -eq 0 ]; then echo "All checks passed. Next: make verify-ollama"; else
  echo "$fails check(s) failed."
  echo "If 'agent -> Ollama' failed: sudo bash scripts/setup_ollama_host.sh"
  echo "If the model check failed:  ollama pull $MODEL"
fi
exit "$fails"
