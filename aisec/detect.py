"""Detections for misuse of a self-hosted LLM API, run over the Caddy AI-proxy JSON access log.

    python3 detect.py ai-access.log [--manifest ai-attack-manifest.jsonl] [--json alerts.json]

With --manifest, every alert is scored against the labelled attack windows
(same User-Agent, overlapping time). An alert that matches no attack is a false positive.
"""
from __future__ import annotations

import argparse
import json
import posixpath
import re
from urllib.parse import unquote
from collections import defaultdict, deque
from dataclasses import dataclass

KNOWN_CLIENTS = {"lab-delegate/1", "poisoned-analyst/1"}   # tools the lab itself runs
MGMT = ("/api/pull", "/api/push", "/api/delete", "/api/create", "/api/copy", "/api/blobs")
INFERENCE = ("/api/generate", "/api/chat", "/api/embed", "/api/embeddings", "/v1/")  # all OpenAI-compatible paths
BIG_BODY = 256_000   # bytes; the lab's own largest prompts are under 20 kB (red-team: 999,999 B slipped under 1 MB)


def norm_path(raw: str) -> str:
    """Normalise a logged URI the way a server would before routing (red-team: //api/pull, /api/%70ull, ..)."""
    p = raw.split("?", 1)[0]
    for _ in range(3):                      # repeated percent-decoding defeats double encoding
        q = unquote(p)
        if q == p:
            break
        p = q
    p = re.sub(r"/+", "/", "/" + p.replace("\\", "/"))   # normpath keeps a leading "//"
    p = posixpath.normpath(p).lower()
    return "/" if p in ("", ".") else p

# id, title, severity, MITRE ATLAS, MITRE ATT&CK
RULES = {
    "AI-001": ("Unauthenticated discovery of the inference API", "medium",
               "AML.T0040 AI Model Inference API Access (reconnaissance)", "T1595 Active Scanning"),
    "AI-002": ("API token guessing", "high", "AML.T0040", "T1110 Brute Force"),
    "AI-003": ("Model management attempted through the proxy", "high",
               "AML.T0018 Manipulate AI Model / AML.T0010 AI Supply Chain Compromise", "T1565 Data Manipulation"),
    "AI-004": ("Bulk inference from an unrecognised client", "medium",
               "AML.T0034 Cost Harvesting", "T1496 Resource Hijacking"),
    "AI-005": ("Oversized request to the model", "medium",
               "AML.T0024 Exfiltration via AI Inference API / AML.T0029 Denial of AI Service",
               "T1499 Endpoint Denial of Service"),
    "AI-006": ("Authenticated use from a never-seen client", "low",
               "AML.T0040 AI Model Inference API Access", "T1078 Valid Accounts"),
    "AI-007": ("Request blocked by the proxy (403)", "medium",
               "AML.T0018 / AML.T0010", "T1565 Data Manipulation"),
    "AI-008": ("Sustained token guessing across all clients", "high", "AML.T0040", "T1110 Brute Force"),
}


@dataclass
class Req:
    ts: float
    client: str
    ua: str
    method: str
    path: str
    status: int
    bytes_read: int


def load(path: str) -> list[Req]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            try:
                r = json.loads(line)
                q = r["request"]
            except (json.JSONDecodeError, KeyError):
                continue
            ua = (q.get("headers", {}).get("User-Agent") or ["-"])[0]
            out.append(Req(r["ts"], q.get("client_ip") or q.get("remote_ip", "?"), ua, q["method"],
                           norm_path(q["uri"]), int(r["status"]), int(r.get("bytes_read", 0))))
    return sorted(out, key=lambda x: x.ts)


def detect(reqs: list[Req]) -> list[dict]:
    alerts: list[dict] = []
    open_: dict[tuple, dict] = {}

    def fire(rule, key, r, reason, window=300):
        k = (rule, key)
        a = open_.get(k)
        if a and r.ts - a["last"] <= window:      # extend an alert that is still open
            a["last"], a["count"] = r.ts, a["count"] + 1
            return
        a = {"rule": rule, "title": RULES[rule][0], "severity": RULES[rule][1], "atlas": RULES[rule][2],
             "attack": RULES[rule][3], "client": key[0], "user_agent": key[1], "first": r.ts, "last": r.ts,
             "count": 1, "reason": reason}
        open_[k] = a
        alerts.append(a)

    w401 = defaultdict(deque)          # 1-minute window of 401s per client
    all401 = defaultdict(deque)        # 1-hour window of 401s per source IP, any User-Agent
    paths401 = defaultdict(deque)      # 5-minute window of (ts, path) with 401
    infer = defaultdict(deque)         # 5-minute window of inference calls
    seen_ok = set(KNOWN_CLIENTS)
    for r in reqs:
        key = (r.client, r.ua)
        if r.status == 401:
            q = w401[key]
            q.append(r.ts)
            while q and r.ts - q[0] > 60:
                q.popleft()
            if len(q) >= 20:
                fire("AI-002", key, r, f"{len(q)} rejected tokens in 60 s")
            p = paths401[key]
            p.append((r.ts, r.path))
            while p and r.ts - p[0][0] > 300:
                p.popleft()
            distinct = {x[1] for x in p}
            if len(distinct) >= 3:
                fire("AI-001", key, r, f"{len(distinct)} different API paths probed without a token")
        if r.path.startswith(MGMT):
            fire("AI-003", key, r, f"{r.method} {r.path} -> {r.status}")
        if r.status == 403 and not r.path.startswith(MGMT):
            fire("AI-007", key, r, f"{r.method} {r.path} blocked")
        if r.status == 401:                 # UA-free: rotating User-Agents or going slow doesn't hide volume
            g = all401[r.client]
            g.append(r.ts)
            while g and r.ts - g[0] > 3600:
                g.popleft()
            if len(g) >= 60:
                fire("AI-008", (r.client, "*any client*"), r, f"{len(g)} rejected tokens in 1 h", window=3600)
        if r.status == 413 or r.bytes_read > BIG_BODY:
            fire("AI-005", key, r, f"request of {r.bytes_read} bytes, status {r.status}")
        if 200 <= r.status < 300:
            if r.ua not in seen_ok:
                seen_ok.add(r.ua)
                fire("AI-006", key, r, "first successful call from this client")
            if r.path.startswith(INFERENCE) and r.ua not in KNOWN_CLIENTS:
                q = infer[key]
                q.append(r.ts)
                while q and r.ts - q[0] > 300:
                    q.popleft()
                if len(q) >= 10:
                    fire("AI-004", key, r, f"{len(q)} inference calls in 5 min")
    return alerts


EXPECTED = {"slow_rotating_guess": {"AI-008"}, "recon_unauth": {"AI-001"}, "token_bruteforce": {"AI-002"}, "model_tamper": {"AI-003"},
            "cost_harvest": {"AI-004"}, "oversized_request": {"AI-005"}, "new_client": {"AI-006"},
            "admin_test": {"AI-003", "AI-006", "AI-001"}}


def score(alerts, manifest):
    rows = []
    for a in alerts:
        hit = next((m for m in manifest if (a["user_agent"].startswith(m["user_agent"])
                                            or a["user_agent"] == "*any client*")   # AI-008 is keyed by IP only
                    and a["first"] <= m["end"] + 5 and a["last"] >= m["start"] - 5), None)
        a["label"] = hit["attack"] if hit else None
        a["verdict"] = "TP" if hit else "FP"
    for m in manifest:
        fired = {a["rule"] for a in alerts if a["label"] == m["attack"]}
        want = EXPECTED.get(m["attack"], set())
        rows.append({"attack": m["attack"], "expected": sorted(want), "fired": sorted(fired),
                     "detected": bool(want & fired)})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log")
    ap.add_argument("--manifest")
    ap.add_argument("--json")
    a = ap.parse_args()
    reqs = load(a.log)
    alerts = detect(reqs)
    print(f"{len(reqs)} requests, {len(alerts)} alerts")
    if a.manifest:
        manifest = [json.loads(l) for l in open(a.manifest, encoding="utf-8") if l.strip()]
        rows = score(alerts, manifest)
        print("\nattack               expected     fired                  detected")
        for r in rows:
            print(f"{r['attack']:20} {','.join(r['expected']):12} {','.join(r['fired']) or '-':22} {r['detected']}")
        tp = sum(x["verdict"] == "TP" for x in alerts)
        print(f"\nalerts: {tp} TP, {len(alerts) - tp} FP; attacks detected {sum(r['detected'] for r in rows)}/{len(rows)}")
        for x in alerts:
            if x["verdict"] == "FP":
                print("  FP:", x["rule"], x["user_agent"], x["reason"])
    for x in alerts:
        print(f"{x['rule']} [{x['severity']}] {x['user_agent'][:30]:30} {x['reason']}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(alerts, fh, indent=1)


if __name__ == "__main__":
    main()
