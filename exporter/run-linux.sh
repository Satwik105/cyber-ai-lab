#!/usr/bin/env bash
# Start labexporter on the Linux node if it is not already running. Called from cron @reboot and every 5 min.
LAB="$HOME/cyber-ai-lab"
pgrep -f "labexporter.py --listen 127.0.0.1:9500" >/dev/null && exit 0
nohup "$LAB/.venv/bin/python" "$LAB/exporter/labexporter.py" --listen 127.0.0.1:9500 \
  --token-file "$LAB/secrets/exporter-token.txt" \
  --alerts-file "$LAB/data/ai-alerts.json" >>"$LAB/data/labexporter.log" 2>&1 &
