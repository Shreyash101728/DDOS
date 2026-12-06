#!/usr/bin/env bash
# Run ON THE UBUNTU HOST with sudo. Makes Ollama reachable from the lab containers:
#   1. Ollama listens on all interfaces (by default it only listens on 127.0.0.1, which a container cannot reach).
#   2. If ufw is active: allow the lab subnet, deny everyone else. Ollama has no login, so it must not be open to your LAN or campus Wi-Fi.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo: sudo bash scripts/setup_ollama_host.sh"; exit 1; }
LAB=172.30.0.0/24
systemctl list-unit-files ollama.service >/dev/null 2>&1 || { echo "ollama.service not found. Install Ollama first."; exit 1; }
mkdir -p /etc/systemd/system/ollama.service.d
cat > /etc/systemd/system/ollama.service.d/netassist.conf <<EOF
[Service]
Environment="OLLAMA_HOST=0.0.0.0:11434"
EOF
systemctl daemon-reload
systemctl restart ollama
echo "Ollama now listens on 0.0.0.0:11434."
if command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
  ufw allow from "$LAB" to any port 11434 proto tcp comment 'NetAssist lab to Ollama' >/dev/null
  ufw deny 11434/tcp comment 'Ollama: not for other machines' >/dev/null
  echo "ufw: allowed $LAB, denied everyone else on port 11434."
else
  echo "WARNING: ufw is not active, so any machine on your network can use this Ollama."
  echo "Turn ufw on and rerun this script, or undo it when you finish:"
  echo "  sudo rm /etc/systemd/system/ollama.service.d/netassist.conf && sudo systemctl daemon-reload && sudo systemctl restart ollama"
fi
