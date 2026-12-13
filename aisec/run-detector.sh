#!/usr/bin/env bash
# Cron: every 5 minutes, re-run AI-abuse detections over the proxy log (atomic write).
LAB="$HOME/cyber-ai-lab"
python3 "$LAB/aisec/detect.py" "$LAB/data/ai-logs/ai-access.log" --json "$LAB/data/ai-alerts.json.tmp" >/dev/null 2>>"$LAB/data/detector.log" \
  && mv "$LAB/data/ai-alerts.json.tmp" "$LAB/data/ai-alerts.json"
