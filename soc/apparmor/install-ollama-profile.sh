#!/usr/bin/env bash
# Install the Ollama AppArmor profile in COMPLAIN mode and restart Ollama so it attaches.
# Run with: sudo bash ~/cyber-ai-lab/apparmor/install-ollama-profile.sh
# Enforce:  sudo bash ~/cyber-ai-lab/apparmor/install-ollama-profile.sh --enforce
# Undo:     sudo bash ~/cyber-ai-lab/apparmor/install-ollama-profile.sh --remove
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
SRC=/home/labuser/cyber-ai-lab/apparmor/usr.local.bin.ollama
DST=/etc/apparmor.d/usr.local.bin.ollama

if [ "${1:-}" = "--remove" ]; then
  apparmor_parser -R "$DST" 2>/dev/null || true
  rm -f "$DST"
  systemctl restart ollama
  echo "Profile removed; Ollama restarted unconfined."
  exit 0
fi

apparmor_parser -Q -K "$SRC"            # syntax check only, loads nothing
install -m 644 -o root -g root "$SRC" "$DST"
[ "${1:-}" = "--enforce" ] && sed -i 's/flags=(attach_disconnected, complain)/flags=(attach_disconnected)/' "$DST"
apparmor_parser -r -W "$DST"            # load (complain unless --enforce)
systemctl restart ollama
sleep 3
P=$(pgrep -x ollama | head -1)
echo "Ollama pid $P runs under: $(cat /proc/$P/attr/current)"
aa-status | grep -E "ollama" | head -4
