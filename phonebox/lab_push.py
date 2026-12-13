"""Push Cyber-AI lab status from Prometheus to the PhoneBox desk panel.

Reads Prometheus through the LabMonitor SSH tunnel (127.0.0.1:9090) and posts to the
PhoneBox agent on this PC (127.0.0.1:8765, no key needed locally). Every value has a
TTL, so if this bridge or the tunnel stops, the panel goes blank instead of showing
stale "all good". New firing alerts also raise a phone notification.

Keys for "Pushed value" widgets: lab_nodes, lab_ollama, lab_alerts, lab_ai_alerts,
lab_linux_gpu, lab_linux_ram, lab_wazuh.

Run once: python lab_push.py --once     Loop: pythonw lab_push.py
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

PROM = "http://127.0.0.1:9090/api/v1/query?query="
PB = "http://127.0.0.1:8765/api"
TTL = 180
STATE = Path(__file__).with_name(".alert-state.json")


def prom(q: str) -> list[dict]:
    with urllib.request.urlopen(PROM + urllib.parse.quote(q), timeout=5) as r:
        return json.load(r)["data"]["result"]


def push(key: str, payload: dict) -> None:
    payload.setdefault("ttl", TTL)
    req = urllib.request.Request(
        f"{PB}/push/{key}?ttl={TTL}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    urllib.request.urlopen(req, timeout=5).close()


def notify(title: str, text: str, level: str) -> None:
    body = {"title": title, "text": text, "level": level, "vibrate": True, "wake": level == "error"}
    req = urllib.request.Request(
        f"{PB}/notify", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST",
    )
    urllib.request.urlopen(req, timeout=5).close()


def val(rows: list[dict], default: float = 0.0) -> float:
    return float(rows[0]["value"][1]) if rows else default


def collect() -> dict[str, dict]:
    out: dict[str, dict] = {}

    nodes = {r["metric"].get("node", "?"): r["value"][1] == "1" for r in prom('up{job="lab"}')}
    down = [n for n, ok in nodes.items() if not ok]
    out["lab_nodes"] = {
        "title": "Lab nodes",
        "value": f"{sum(nodes.values())}/{len(nodes)} up",
        "level": "error" if down or not nodes else "ok",
        "items": [{"label": n, "value": "up" if ok else "DOWN", "level": "ok" if ok else "error"}
                  for n, ok in sorted(nodes.items())],
    }

    oll = {r["metric"].get("node", "?"): r["value"][1] == "1" for r in prom("lab_ollama_up")}
    out["lab_ollama"] = {
        "title": "Ollama",
        "value": " · ".join(f"{n} {'up' if ok else 'down'}" for n, ok in sorted(oll.items())) or "no data",
        "level": "ok" if oll and all(oll.values()) else "warn",
    }

    firing = prom('ALERTS{alertstate="firing"}')
    names = sorted({f'{r["metric"]["alertname"]} ({r["metric"].get("node", r["metric"].get("rule", ""))})'
                    for r in firing})
    out["lab_alerts"] = {
        "title": "Firing alerts",
        "value": len(names),
        "level": "ok" if not names else "error",
        "items": names[:8],
    }

    ai = prom("lab_ai_alerts")
    ai_total = sum(float(r["value"][1]) for r in ai)
    out["lab_ai_alerts"] = {
        "title": "AI-abuse findings",
        "value": int(ai_total),
        "sub": "detector OK" if val(prom("lab_ai_detector_ok"), 0) == 1 else "DETECTOR BROKEN",
        "level": "ok" if ai_total == 0 else "warn",
        "items": [f'{r["metric"].get("rule", "?")}: {int(float(r["value"][1]))}' for r in ai][:8],
    }

    temp = val(prom('lab_gpu_temp_celsius{node="linux"}'), -1)
    gpu = val(prom('lab_gpu_util_percent{node="linux"}'), 0)
    out["lab_linux_gpu"] = {
        "title": "Linux GPU", "value": round(temp), "unit": "°C", "sub": f"{gpu:.0f}% busy",
        "level": "error" if temp > 85 else "warn" if temp > 75 else "ok",
        "progress": max(0, min(100, temp)),
    }

    ram = val(prom('lab_memory_used_bytes{node="linux"} / lab_memory_total_bytes{node="linux"} * 100'))
    out["lab_linux_ram"] = {
        "title": "Linux RAM", "value": round(ram), "unit": "%",
        "level": "error" if ram > 92 else "warn" if ram > 80 else "ok", "progress": ram,
    }

    wz = prom("lab_wazuh_alerts_15m")
    if wz:
        n = val(wz)
        high = val(prom("lab_wazuh_high_alerts_15m"))
        top = sorted(prom("lab_wazuh_top_rule_15m"), key=lambda r: -float(r["value"][1]))
        out["lab_wazuh"] = {
            "title": "Wazuh alerts (15 min)",
            "value": int(n),
            "sub": f"{int(high)} high (level 10+)",
            "level": "error" if high else "warn" if n else "ok",
            "items": [f'{int(float(r["value"][1]))}x L{r["metric"]["level"]} {r["metric"]["desc"]}' for r in top][:5],
        }
    elif prom("lab_wazuh_ok"):
        out["lab_wazuh"] = {"title": "Wazuh", "value": "stats stale", "level": "warn"}
    return out


def alert_changes(current: dict[str, dict]) -> None:
    now = set(current["lab_alerts"]["items"])
    try:
        before = set(json.loads(STATE.read_text()))
    except (OSError, ValueError):
        before = set()
    for a in sorted(now - before):
        notify("Lab alert", a, "error")
    for a in sorted(before - now):
        notify("Lab alert resolved", a, "ok")
    STATE.write_text(json.dumps(sorted(now)))


def tick() -> str:
    try:
        data = collect()
    except OSError as e:
        try:
            push("lab_nodes", {"title": "Lab nodes", "value": "no link", "level": "error",
                               "sub": "LabMonitor tunnel down?"})
        except OSError:
            pass
        return f"prometheus unreachable: {e}"
    for k, v in data.items():
        push(k, v)
    alert_changes(data)
    return f"pushed {len(data)} values"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--every", type=int, default=30)
    a = ap.parse_args()
    while True:
        try:
            msg = tick()
        except OSError as e:
            msg = f"phonebox unreachable: {e}"
        if a.once:
            print(msg)
            return
        time.sleep(a.every)


if __name__ == "__main__":
    main()
