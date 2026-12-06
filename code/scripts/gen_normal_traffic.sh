#!/usr/bin/env bash
# Legitimate background traffic from the client container: HTTP + ping (run in background during demos).
SERVER="${NETASSIST_SERVER_IP:-172.30.0.10}"
while true; do
  curl -s -o /dev/null --max-time 2 "http://$SERVER/" &
  ping -c 1 -W 1 "$SERVER" >/dev/null 2>&1 &
  sleep 0.2
done
