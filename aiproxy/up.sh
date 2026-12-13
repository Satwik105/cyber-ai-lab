#!/usr/bin/env bash
set -euo pipefail
LAB="$HOME/cyber-ai-lab"
mkdir -p "$LAB/data/caddy" "$LAB/data/ai-logs"
docker rm -f lab-aiproxy >/dev/null 2>&1 || true
docker run -d --name lab-aiproxy --restart unless-stopped --network host \
  --user "$(id -u):$(id -g)" --security-opt no-new-privileges --cap-drop ALL --cap-add NET_BIND_SERVICE \
  -e XDG_DATA_HOME=/data -e XDG_CONFIG_HOME=/data \
  -e AI_TOKEN="$(cat "$LAB/secrets/ai-token.txt")" \
  -v "$LAB/aiproxy/Caddyfile:/etc/caddy/Caddyfile:ro" \
  -v "$LAB/data/caddy:/data" -v "$LAB/data/ai-logs:/logs" \
  caddy:2.10.0 caddy run --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null
echo started lab-aiproxy
