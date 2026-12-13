#!/usr/bin/env bash
# CIS-based hardening for the Linux lab node. Run with:
#   sudo bash ~/cyber-ai-lab/hardening/harden-linux.sh
# Every change is a separate drop-in file (easy to remove); undo-linux.sh removes them.
# Deliberately NOT changed (see docs/SECURITY-SCORES.md):
#   - sshd DisableForwarding: the dashboard tunnel needs SSH port forwarding
#   - default-deny OUTGOING firewall: would break updates, Tailscale and Ollama downloads
#   - avahi (mDNS): may be used for LAN discovery; disable with --no-avahi if not needed
#   - separate /tmp, /var/tmp, /var/log/audit partitions: need repartitioning
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
NO_AVAHI=0; [ "${1:-}" = "--no-avahi" ] && NO_AVAHI=1
BK=/root/hardening-backup-$(date +%Y%m%d-%H%M%S); mkdir -p "$BK"
cp -a /etc/ssh/sshd_config /etc/ssh/sshd_config.d "$BK/" 2>/dev/null || true
ufw status numbered >"$BK/ufw-before.txt"
echo "Backup: $BK"

# 1. SSH: fewer guesses per connection, drop idle/half-open sessions, limit unauthenticated floods.
cat >/etc/ssh/sshd_config.d/10-lab-hardening.conf <<'EOF'
# Lab CIS hardening (remove this file to undo)
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
MaxStartups 10:30:60
MaxSessions 10
LogLevel VERBOSE
EOF
chmod 600 /etc/ssh/sshd_config
if sshd -t; then
  systemctl try-reload-or-restart ssh
  echo "1. SSH hardened and reloaded (your open sessions stay connected)"
else
  rm /etc/ssh/sshd_config.d/10-lab-hardening.conf
  echo "1. SSH config test FAILED: change removed, nothing reloaded"
fi

# 2. AppArmor tools, so profiles can be listed and put into enforce mode.
apt-get install -y -qq apparmor-utils >/dev/null
echo "2. AppArmor utils installed. Profiles:"
aa-status --enabled && aa-status | grep -E "profiles are (loaded|in enforce|in complain)" | sed 's/^/   /'

# 3. Core dumps: none for setuid programs, none by default for users (they can contain secrets).
cat >/etc/sysctl.d/60-lab-coredump.conf <<'EOF'
fs.suid_dumpable = 0
EOF
sysctl -q -p /etc/sysctl.d/60-lab-coredump.conf
cat >/etc/security/limits.d/60-lab-coredump.conf <<'EOF'
* hard core 0
EOF
echo "3. Core dumps restricted"

# 4. Firewall: incoming already defaults to DROP. Add the CIS loopback rules
#    (loopback allowed; traffic claiming to come from 127.0.0.0/8 on other interfaces denied).
ufw allow in on lo >/dev/null
ufw deny in from 127.0.0.0/8 >/dev/null
ufw deny in from ::1 >/dev/null
echo "4. ufw loopback rules added"
ufw status verbose | sed -n '1,4p' | sed 's/^/   /'

# 5. Cron files readable only by root.
chown root:root /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
chmod og-rwx /etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
echo "5. Cron permissions tightened (your own crontab is unaffected)"

# 6. Optional: avahi
if [ "$NO_AVAHI" = 1 ]; then
  systemctl disable --now avahi-daemon.socket avahi-daemon.service
  echo "6. avahi disabled"
else
  echo "6. avahi left running (re-run with --no-avahi to disable)"
fi

systemctl restart wazuh-agent 2>/dev/null && echo "Wazuh agent restarted: it re-scans shortly."
