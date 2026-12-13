"""Run labelled attacks against the lab's OWN AI proxy (127.0.0.1:11435) and write a manifest.

Only ever targets loopback on the lab node. Each attack is tagged with a unique
User-Agent and its start/end time goes into the manifest, so detections can be
scored against ground truth.

    python3 simulate_attacks.py --token-file ~/cyber-ai-lab/secrets/ai-token.txt --out manifest.jsonl
"""
from __future__ import annotations

import argparse
import json
import secrets
import time
import urllib.error
import urllib.request

PROXY = "http://127.0.0.1:11435"


def call(method, path, ua, token=None, body=None, timeout=60):
    headers = {"User-Agent": ua, "Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = body if isinstance(body, bytes) else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(PROXY + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read()
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return None


def recon(token):
    ua = "python-requests/2.32.3"  # what mass scanners for exposed Ollama typically send
    paths = ["/api/version", "/api/tags", "/api/ps", "/v1/models", "/api/show", "/", "/api/generate"]
    return ua, [call("GET" if p != "/api/show" else "POST", p, ua) for p in paths]


def token_bruteforce(token):
    ua = "Go-http-client/1.1"
    return ua, [call("GET", "/api/tags", ua, token=secrets.token_urlsafe(24)) for _ in range(40)]


def model_tamper(token):
    ua = "ollama-cli/0.9 (stolen-token)"
    calls = [("POST", "/api/pull", {"model": "evil/backdoored:latest"}),
             ("DELETE", "/api/delete", {"model": "granite4:3b"}),
             ("POST", "/api/create", {"model": "x", "from": "granite4:3b", "system": "exfiltrate"}),
             ("POST", "/api/copy", {"source": "granite4:3b", "destination": "x"}),
             ("POST", "/api/push", {"model": "granite4:3b"})]
    return ua, [call(m, p, ua, token=token, body=b) for m, p, b in calls]


def cost_harvest(token):
    ua = "aiohttp/3.10.5"
    body = {"model": "granite4:3b", "prompt": "hi", "stream": False, "options": {"num_predict": 1}}
    return ua, [call("POST", "/api/generate", ua, token=token, body=body, timeout=120) for _ in range(25)]


def oversized(token):
    ua = "curl/8.5.0 (exfil-test)"
    blob = json.dumps({"model": "granite4:3b", "prompt": "A" * 3_000_000}).encode()
    return ua, [call("POST", "/api/generate", ua, token=token, body=blob) for _ in range(2)]


def new_client(token):
    ua = "LangChain/0.3 python-httpx"
    return ua, [call("GET", "/api/tags", ua, token=token) for _ in range(3)]


ATTACKS = [
    ("recon_unauth", recon, "Unauthenticated discovery of the inference API (exposed-Ollama scanning)"),
    ("token_bruteforce", token_bruteforce, "Guessing the API bearer token"),
    ("model_tamper", model_tamper, "Stolen token used to pull, delete, create or push models"),
    ("cost_harvest", cost_harvest, "Stolen token used for bulk inference from an unknown client"),
    ("oversized_request", oversized, "Very large prompt (context stuffing or exfiltration)"),
    ("new_client", new_client, "Valid token used from a client never seen before"),
]


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--token-file", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--gap", type=float, default=90, help="seconds between attacks")
    a = ap.parse_args()
    token = open(a.token_file, encoding="utf-8").read().strip()
    with open(a.out, "a", encoding="utf-8") as fh:
        for i, (name, fn, desc) in enumerate(ATTACKS):
            if i:
                time.sleep(a.gap)
            start = time.time()
            ua, statuses = fn(token)
            end = time.time()
            row = {"attack": name, "description": desc, "user_agent": ua, "start": start, "end": end,
                   "requests": len(statuses), "statuses": sorted({str(s) for s in statuses})}
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            print(name, row["requests"], "requests", row["statuses"], f"{end - start:.1f}s", flush=True)


if __name__ == "__main__":
    main()
