#!/usr/bin/env bash
# Real-kernel lab WITHOUT Docker: same addresses and interface names as docker-compose.yml, built from network namespaces.
# Useful when Docker is unavailable. Needs root.    sudo tests/lab/netns_lab.sh up|down|restart-server
set -u
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${LAB_PYTHON:-python3}"
RUN="${LAB_RUN:-/tmp/netassist-lab}"
ns() { ip netns exec "na-$1" "${@:2}"; }

kill_ns() { ip netns pids "na-$1" 2>/dev/null | xargs -r kill -9 2>/dev/null; }

node() { # name ip
  ip link del "ve-$1" 2>/dev/null   # namespace deletion removes veth pairs asynchronously; do not race with it
  ip netns add "na-$1"
  ip link add "ve-$1" type veth peer name eth0 netns "na-$1"
  ip link set "ve-$1" master br-lab up
  ns "$1" ip link set lo up
  ns "$1" ip addr add "$2/24" dev eth0
  ns "$1" ip link set eth0 up
  ns "$1" ip route add default via 172.30.0.1
}

start_server() {
  ns server env PYTHONPATH="$ROOT" NETASSIST_BACKEND=real NETASSIST_IFACE=eth0 NETASSIST_STATE="$RUN/state" NETASSIST_LOGS="$RUN/logs" \
    NETASSIST_RULES="$ROOT/rules" NETASSIST_SERVER_IP=172.30.0.10 NETASSIST_CLIENT_IP=172.30.0.20 \
    bash -c "cd '$ROOT' && exec '$PY' -m mcp_server.server --http 0.0.0.0 8000" >"$RUN/server.log" 2>&1 &
  echo $! >"$RUN/server.pid"
}

case "${1:-}" in
  up)
    mkdir -p "$RUN/www" "$RUN/state" "$RUN/logs"; echo ok >"$RUN/www/index.html"
    ip link add br-lab type bridge; ip addr add 172.30.0.1/24 dev br-lab; ip link set br-lab up
    node server 172.30.0.10; node client 172.30.0.20; node trafficgen 172.30.0.66; node agent 172.30.0.5
    ns server bash -c "cd '$RUN/www' && exec '$PY' -m http.server 80" >/dev/null 2>&1 &
    ns server "$PY" -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',22)); s.listen(64)
while True: s.accept()[0].close()" >/dev/null 2>&1 &
    ns server iperf3 -s -D
    for n in client trafficgen; do
      ns "$n" env LAB_CIDR=172.30.0.0/24 ALLOW_FLOOD=1 FLOOD_ALLOW_ANY_HOST=1 NETASSIST_PROBE_PORT=9000 PYTHONPATH="$ROOT" "$PY" "$ROOT/scripts/probe_agent.py" >"$RUN/probe-$n.log" 2>&1 &
    done
    start_server
    for _ in $(seq 1 40); do ns agent bash -c '</dev/tcp/172.30.0.10/8000' 2>/dev/null && break; sleep 0.5; done
    echo "lab up"
    ;;
  restart-server)  # Same effect as 'docker restart server': the namespace, its qdiscs and its iptables are destroyed; state/ survives.
    kill_ns server; sleep 0.3
    ip netns del na-server; sleep 0.3
    node server 172.30.0.10
    ns server bash -c "cd '$RUN/www' && exec '$PY' -m http.server 80" >/dev/null 2>&1 &
    ns server "$PY" -c "
import socket
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',22)); s.listen(64)
while True: s.accept()[0].close()" >/dev/null 2>&1 &
    ns server iperf3 -s -D
    start_server
    for _ in $(seq 1 40); do ns agent bash -c '</dev/tcp/172.30.0.10/8000' 2>/dev/null && break; sleep 0.5; done
    echo "server restarted in a new namespace"
    ;;
  down)
    for n in server client trafficgen agent; do kill_ns "$n"; ip link del "ve-$n" 2>/dev/null; ip netns del "na-$n" 2>/dev/null; done
    ip link del br-lab 2>/dev/null
    rm -rf "$RUN"
    echo "lab down"
    ;;
  *) echo "usage: $0 up|down|restart-server"; exit 2 ;;
esac
