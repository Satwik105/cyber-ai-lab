#!/usr/bin/env bash
# Install the Wazuh agent 4.14.11 on this Linux node and register it with the local manager.
# Run with: sudo bash ~/cyber-ai-lab/install-linux-agent.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
USER_HOME=/home/labuser
PW=$(grep '^WAZUH_ENROLL_PASSWORD=' "$USER_HOME/cyber-ai-lab/secrets/wazuh.env" | cut -d= -f2)
[ -n "$PW" ] || { echo "enrolment password not found"; exit 1; }

# Wazuh's signed apt repository (key stored in its own keyring, used only for this repo)
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" >/etc/apt/sources.list.d/wazuh.list
apt-get update -o Dir::Etc::sourcelist=sources.list.d/wazuh.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0

# Manager is this machine; its agent ports listen on the Tailscale IP only.
WAZUH_MANAGER="${LINUX_TS_IP:?set LINUX_TS_IP}" WAZUH_REGISTRATION_SERVER="${LINUX_TS_IP}" \
WAZUH_REGISTRATION_PASSWORD="$PW" WAZUH_AGENT_NAME=linux-node \
  apt-get install -y wazuh-agent=4.14.11-1

# Pin the version so a normal apt upgrade cannot jump ahead of the manager.
apt-mark hold wazuh-agent
systemctl daemon-reload
systemctl enable --now wazuh-agent
sleep 5
systemctl --no-pager --lines=0 status wazuh-agent | head -3
tail -5 /var/ossec/logs/ossec.log
