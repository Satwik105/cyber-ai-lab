#!/usr/bin/env bash
# Wazuh 4.14.11 single-node on the Linux lab node, hardened before first start.
# - Ports bound to loopback, except agent enrolment/events (1514/1515) on the Tailscale IP only.
# - Default passwords replaced with random ones (kept in ~/cyber-ai-lab/secrets/wazuh.env, mode 600).
# - Indexer heap 1 GB; containers memory-capped.
set -euo pipefail
TS_IP="${LINUX_TS_IP:?set LINUX_TS_IP to the server Tailscale IP}"
DIR=/mnt/storage/lab/wazuh-docker/single-node
SECRETS=$HOME/cyber-ai-lab/secrets
cd "$DIR"

gen() { # 24 chars with upper, lower, digit and one symbol (Wazuh API policy)
  echo "$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)Aa1."
}

if [ ! -f "$SECRETS/wazuh.env" ]; then
  umask 077
  mkdir -p "$SECRETS"
  {
    echo "WAZUH_INDEXER_PASSWORD=$(gen)"
    echo "WAZUH_DASHBOARD_PASSWORD=$(gen)"
    echo "WAZUH_API_PASSWORD=$(gen)"
  } >"$SECRETS/wazuh.env"
fi
cp "$SECRETS/wazuh.env" .env && chmod 600 .env
set -a; . ./.env; set +a

# Ports and passwords in docker-compose.yml
python3 - "$TS_IP" <<'PY'
import re, sys
ts = sys.argv[1]
p = "docker-compose.yml"
s = open(p).read()
rep = {
    '- "1514:1514"': f'- "{ts}:1514:1514"',
    '- "1515:1515"': f'- "{ts}:1515:1515"',
    '- "514:514/udp"': '- "127.0.0.1:514:514/udp"',
    '- "55000:55000"': '- "127.0.0.1:55000:55000"',
    '- "9200:9200"': '- "127.0.0.1:9200:9200"',
    "- 443:5601": '- "127.0.0.1:5601:5601"',
    "INDEXER_PASSWORD=SecretPassword": "INDEXER_PASSWORD=${WAZUH_INDEXER_PASSWORD}",
    "DASHBOARD_PASSWORD=kibanaserver": "DASHBOARD_PASSWORD=${WAZUH_DASHBOARD_PASSWORD}",
    "API_PASSWORD=MyS3cr37P450r.*-": "API_PASSWORD=${WAZUH_API_PASSWORD}",
}
for a, b in rep.items():
    if a in s:
        s = s.replace(a, b)
    elif b not in s:
        sys.exit(f"pattern not found: {a}")
for svc, mem in (("wazuh.manager", "1g"), ("wazuh.indexer", "2g"), ("wazuh.dashboard", "1g")):
    s = re.sub(rf"(\n  {re.escape(svc)}:\n(?:    .*\n)*?    restart: always\n)(?!    mem_limit)",
               rf"\1    mem_limit: {mem}\n", s, count=1)
data = "/mnt/storage/lab/wazuh-data/indexer"
if "driver_opts" not in s:
    s, n = re.subn(r"\n  wazuh-indexer-data:\n",
                   "\n  wazuh-indexer-data:\n    driver: local\n    driver_opts:\n"
                   f"      type: none\n      o: bind\n      device: {data}\n", s, count=1)
    if n != 1:
        sys.exit("indexer volume not found")
open(p, "w").write(s)
PY
mkdir -p /mnt/storage/lab/wazuh-data/indexer
chmod 700 /mnt/storage/lab/wazuh-data

# Indexer user hashes (admin, kibanaserver) set before the security index is first created
hash() {
  docker run --rm wazuh/wazuh-indexer:4.14.11 bash -c \
    'JAVA_HOME=/usr/share/wazuh-indexer/jdk bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$0"' "$1" \
    | grep -E '^\$2[aby]\$' | tail -1
}
ADMIN_HASH=$(hash "$WAZUH_INDEXER_PASSWORD")
KIBANA_HASH=$(hash "$WAZUH_DASHBOARD_PASSWORD")
[ -n "$ADMIN_HASH" ] && [ -n "$KIBANA_HASH" ] || { echo "hash generation failed"; exit 1; }
python3 - "$ADMIN_HASH" "$KIBANA_HASH" <<'PY'
import re, sys
p = "config/wazuh_indexer/internal_users.yml"
s = open(p).read()
for user, h in (("admin", sys.argv[1]), ("kibanaserver", sys.argv[2])):
    s, n = re.subn(rf'(\n{user}:\n  hash: )"[^"]*"', lambda m: f'{m.group(1)}"{h}"', s, count=1)
    if n != 1:
        sys.exit(f"user {user} not found")
open(p, "w").write(s)
PY

# Certificates for the indexer/dashboard/manager TLS
[ -d config/wazuh_indexer_ssl_certs ] && ls config/wazuh_indexer_ssl_certs/*.pem >/dev/null 2>&1 \
  || docker compose -f generate-indexer-certs.yml run --rm generator

docker compose up -d
echo "started"
