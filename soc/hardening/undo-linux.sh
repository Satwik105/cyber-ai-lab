#!/usr/bin/env bash
# Undo harden-linux.sh. Run with: sudo bash ~/cyber-ai-lab/hardening/undo-linux.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
rm -f /etc/ssh/sshd_config.d/10-lab-hardening.conf && sshd -t && systemctl try-reload-or-restart ssh
rm -f /etc/sysctl.d/60-lab-coredump.conf /etc/security/limits.d/60-lab-coredump.conf
sysctl -q -w fs.suid_dumpable=2
ufw delete allow in on lo >/dev/null || true
ufw delete deny in from 127.0.0.0/8 >/dev/null || true
ufw delete deny in from ::1 >/dev/null || true
chmod 644 /etc/crontab; chmod 755 /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d
systemctl enable --now avahi-daemon.socket avahi-daemon.service 2>/dev/null || true
echo "Undone (apparmor-utils is left installed; remove with: apt remove apparmor-utils)"
