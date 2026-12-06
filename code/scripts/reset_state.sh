#!/usr/bin/env bash
# Reset the server container to a clean state: remove NetAssist firewall rules, our tc qdiscs, and state files.
# Run INSIDE the server container (or: docker compose exec server scripts/reset_state.sh).
set -u
IFACE="${NETASSIST_IFACE:-eth0}"
iptables -D INPUT -j NETASSIST 2>/dev/null
iptables -F NETASSIST 2>/dev/null
iptables -X NETASSIST 2>/dev/null
tc qdisc del dev "$IFACE" root 2>/dev/null
rm -f "${NETASSIST_STATE:-/app/state}"/{tc_state.json,ledger.jsonl,window.json,baseline.json}
rm -rf "${NETASSIST_STATE:-/app/state}"/fake
rm -rf "${NETASSIST_STATE:-/app/state}"/backups
echo "NetAssist state reset on $IFACE. Restart the server so it reloads clean state: docker compose -f docker/docker-compose.yml restart server"
