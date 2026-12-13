#!/usr/bin/env bash
# Summarise what the Ollama profile WOULD have blocked (complain-mode log entries).
# No sudo needed for users in the adm group. Usage: bash review.sh [since, default "1 day ago"]
SINCE="${1:-1 day ago}"
journalctl -k --since "$SINCE" --no-pager -o cat 2>/dev/null |
  grep -E 'apparmor="(ALLOWED|DENIED)"' | grep 'profile="ollama' |
  sed -E 's/.*apparmor="([A-Z]+)".*operation="([^"]+)".*profile="([^"]+)".*name="([^"]*)".*requested_mask="([^"]*)".*/\1 \3 \2 \5 \4/' |
  sed -E 's#/[0-9]+/#/@{pid}/#g' | sort | uniq -c | sort -rn | head -60
echo "---"
echo "Lines: $(journalctl -k --since "$SINCE" --no-pager -o cat 2>/dev/null | grep -c 'profile="ollama')"
