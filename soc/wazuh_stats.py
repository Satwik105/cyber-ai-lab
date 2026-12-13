"""Summarise recent Wazuh alerts into a small JSON file for labexporter (cron, every 5 min).

Queries the local Wazuh indexer (127.0.0.1:9200) over TLS, verifying its own root CA.
The password is read from secrets/wazuh.env and never leaves this script.
Output (atomic write): {"ok": true, "total_15m": n, "high_15m": n, "by_level": {...},
"top": [{"rule": id, "desc": text, "level": n, "count": n}], "agents": {...}}
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import urllib.request
from pathlib import Path

LAB = Path.home() / "cyber-ai-lab"
OUT = LAB / "data" / "wazuh-stats.json"
URL = "https://127.0.0.1:9200"


def env() -> dict[str, str]:
    out = {}
    for line in (LAB / "secrets" / "wazuh.env").read_text().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def query(path: str, body: dict, auth: str) -> dict:
    ctx = ssl.create_default_context(cafile=str(LAB / "secrets" / "wazuh-root-ca.pem"))
    ctx.check_hostname = False  # cert is issued to "wazuh.indexer"; CA is still verified
    req = urllib.request.Request(
        URL + path, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Basic " + auth},
    )
    with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
        return json.load(r)


def main() -> int:
    e = env()
    auth = base64.b64encode(f"admin:{e['WAZUH_INDEXER_PASSWORD']}".encode()).decode()
    body = {
        "size": 0,
        "query": {"range": {"timestamp": {"gte": "now-15m"}}},
        "aggs": {
            "levels": {"terms": {"field": "rule.level", "size": 20}},
            "top": {"terms": {"field": "rule.id", "size": 5},
                    "aggs": {"d": {"top_hits": {"size": 1, "_source": ["rule.description", "rule.level"]}}}},
            "agents": {"terms": {"field": "agent.name", "size": 20}},
        },
    }
    try:
        r = query("/wazuh-alerts-*/_search", body, auth)
        levels = {int(b["key"]): b["doc_count"] for b in r["aggregations"]["levels"]["buckets"]}
        top = []
        for b in r["aggregations"]["top"]["buckets"]:
            src = b["d"]["hits"]["hits"][0]["_source"]["rule"]
            top.append({"rule": b["key"], "desc": src.get("description", "")[:80],
                        "level": src.get("level", 0), "count": b["doc_count"]})
        data = {
            "ok": True,
            "total_15m": r["hits"]["total"]["value"],
            "high_15m": sum(n for lvl, n in levels.items() if lvl >= 10),
            "by_level": levels,
            "top": top,
            "agents": {b["key"]: b["doc_count"] for b in r["aggregations"]["agents"]["buckets"]},
        }
    except Exception as exc:  # noqa: BLE001 - report failure as data, exporter marks it broken
        data = {"ok": False, "error": type(exc).__name__}
    tmp = OUT.with_suffix(".tmp")
    tmp.write_text(json.dumps(data))
    os.replace(tmp, OUT)
    return 0 if data["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
