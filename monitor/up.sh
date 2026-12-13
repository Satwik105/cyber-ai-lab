#!/usr/bin/env bash
# Start (or restart) the Lab Monitor stack on the Linux node. Idempotent.
# Everything listens on 127.0.0.1 only; reach Grafana through an SSH tunnel.
set -euo pipefail
LAB="$HOME/cyber-ai-lab"
UIDGID="$(id -u):$(id -g)"
PROM_IMG="prom/prometheus:v3.5.0"
GRAF_IMG="grafana/grafana-oss:12.1.1"
NODE_IMG="prom/node-exporter:v1.9.1"

mkdir -p "$LAB/data/prometheus" "$LAB/data/grafana"

run() {  # name, then docker run args
  local name=$1; shift
  docker rm -f "$name" >/dev/null 2>&1 || true
  docker run -d --name "$name" --restart unless-stopped --network host \
    --security-opt no-new-privileges --cap-drop ALL "$@" >/dev/null
  echo "started $name"
}

run lab-prometheus --user "$UIDGID" \
  -v "$LAB/monitor/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  -v "$LAB/monitor/alerts.yml:/etc/prometheus/alerts.yml:ro" \
  -v "$LAB/secrets/exporter-token.txt:/etc/prometheus/secrets/exporter-token.txt:ro" \
  -v "$LAB/data/prometheus:/prometheus" \
  "$PROM_IMG" --config.file=/etc/prometheus/prometheus.yml --storage.tsdb.path=/prometheus \
  --storage.tsdb.retention.time=30d --storage.tsdb.retention.size=2GB \
  --web.listen-address=127.0.0.1:9090

run lab-grafana --user "$UIDGID" \
  -e GF_SERVER_HTTP_ADDR=127.0.0.1 -e GF_SERVER_HTTP_PORT=3000 \
  -e GF_SECURITY_ADMIN_USER=admin -e GF_SECURITY_ADMIN_PASSWORD__FILE=/run/secrets/grafana-admin \
  -e GF_USERS_ALLOW_SIGN_UP=false -e GF_AUTH_ANONYMOUS_ENABLED=false \
  -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false \
  -e GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false -e GF_NEWS_NEWS_FEED_ENABLED=false \
  -e GF_SECURITY_COOKIE_SAMESITE=strict -e GF_SECURITY_DISABLE_GRAVATAR=true \
  -v "$LAB/secrets/grafana-admin.txt:/run/secrets/grafana-admin:ro" \
  -v "$LAB/monitor/grafana/provisioning:/etc/grafana/provisioning:ro" \
  -v "$LAB/monitor/grafana/dashboards:/var/lib/grafana/dashboards:ro" \
  -v "$LAB/data/grafana:/var/lib/grafana" \
  "$GRAF_IMG"

run lab-node-exporter --pid host -v /:/host:ro,rslave \
  "$NODE_IMG" --path.rootfs=/host --web.listen-address=127.0.0.1:9100

docker ps --filter name=lab- --format '{{.Names}}  {{.Image}}  {{.Status}}'
