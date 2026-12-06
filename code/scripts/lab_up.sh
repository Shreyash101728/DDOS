#!/usr/bin/env bash
set -e
# The compose file mounts these two files. If one is missing, Docker silently creates a DIRECTORY in its place and the server
# then refuses to start (or every confirmation fails). Check first and say how to create them.
S="$HOME/netassist-secrets"
for f in authorized_keys confirm_secret; do
  if [ ! -f "$S/$f" ] || [ ! -s "$S/$f" ]; then
    echo "Missing $S/$f (or it is empty, or Docker created a folder there). Create the lab secrets once:"
    echo "  rm -rf \"$S/$f\"; mkdir -p \"$S\""
    echo "  [ -f ~/.ssh/id_ed25519.pub ] || ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519"
    echo "  cp ~/.ssh/id_ed25519.pub \"$S/authorized_keys\""
    echo "  openssl rand -hex 32 > \"$S/confirm_secret\" && chmod 600 \"$S/confirm_secret\""
    exit 1
  fi
done
cd "$(dirname "$0")/../docker"
docker compose up -d --build
echo "Waiting for the MCP server..."
for i in $(seq 1 40); do
  docker compose exec -T agent python -c "import socket;socket.create_connection(('172.30.0.10',8000),2)" 2>/dev/null && break
  sleep 1
done
docker compose ps
echo "Lab is up. Start the assistant with:  docker compose -f docker/docker-compose.yml exec agent python -m agent.cli   (or: make chat). Check the setup with: make doctor"
