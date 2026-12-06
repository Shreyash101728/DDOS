#!/usr/bin/env bash
set -e

# Install SSH public key for admin
mkdir -p /home/admin/.ssh
if [ -f /run/secrets/netassist_authorized_keys ]; then
    install -o admin -g admin -m 600 \
        /run/secrets/netassist_authorized_keys \
        /home/admin/.ssh/authorized_keys
else
    echo "ERROR: SSH public key not mounted"
    exit 1
fi

chown admin:admin /home/admin/.ssh
chmod 700 /home/admin/.ssh

# Start SSH with password authentication disabled
ssh-keygen -A >/dev/null 2>&1
/usr/sbin/sshd \
    -o PasswordAuthentication=no \
    -o KbdInteractiveAuthentication=no \
    -o PubkeyAuthentication=yes \
    -o PermitRootLogin=no

nginx
iperf3 -s -D

echo "services up: sshd:22 nginx:80 iperf3:5201; starting NetAssist MCP server on :8000"
exec python -m mcp_server.server --http 0.0.0.0 8000
