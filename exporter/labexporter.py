"""labexporter: Prometheus metrics for one lab node (host, NVIDIA GPU, Ollama).

Run:  python labexporter.py --listen 127.0.0.1:9500 [--token-file FILE]
Needs psutil. GPU metrics come from nvidia-smi, model metrics from Ollama's local API.
With --token-file, every scrape must send "Authorization: Bearer <token>".
"""
import argparse
import hmac
import json
import os
import platform
import shutil
import subprocess
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil

NODE = platform.node().lower()
OLLAMA = "http://127.0.0.1:11434"
GPU_FIELDS = ["index", "name", "utilization.gpu", "memory.used", "memory.total",
              "temperature.gpu", "power.draw"]


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


class Metrics:
    def __init__(self):
        self.lines, self.seen = [], set()

    def add(self, name, value, help_, kind="gauge", **labels):
        if value is None:
            return
        if name not in self.seen:
            self.lines += [f"# HELP {name} {help_}", f"# TYPE {name} {kind}"]
            self.seen.add(name)
        lab = ",".join(f'{k}="{esc(v)}"' for k, v in labels.items())
        self.lines.append(f"{name}{{{lab}}} {float(value)}" if lab else f"{name} {float(value)}")

    def text(self):
        return "\n".join(self.lines) + "\n"


def num(s):
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


def host(m):
    m.add("lab_cpu_percent", psutil.cpu_percent(interval=None), "CPU use, percent")
    vm = psutil.virtual_memory()
    m.add("lab_memory_used_bytes", vm.total - vm.available, "RAM in use")
    m.add("lab_memory_total_bytes", vm.total, "RAM installed")
    sw = psutil.swap_memory()
    m.add("lab_swap_used_bytes", sw.used, "Swap in use")
    for part in psutil.disk_partitions(all=False):
        skip = part.fstype in ("squashfs", "overlay", "tmpfs", "devtmpfs") or part.mountpoint.startswith(
            ("/snap", "/var/lib/docker", "/run", "/boot/efi"))
        if part.fstype and "cdrom" not in part.opts and not skip:
            try:
                du = psutil.disk_usage(part.mountpoint)
            except OSError:
                continue
            m.add("lab_disk_free_bytes", du.free, "Free disk space", mount=part.mountpoint)
            m.add("lab_disk_total_bytes", du.total, "Disk size", mount=part.mountpoint)
    m.add("lab_uptime_seconds", time.time() - psutil.boot_time(), "Seconds since boot")
    temps = getattr(psutil, "sensors_temperatures", lambda: {})() or {}
    for chip, readings in temps.items():
        if readings:
            m.add("lab_cpu_temp_celsius", max(r.current for r in readings), "Hottest sensor", chip=chip)
    bat = getattr(psutil, "sensors_battery", lambda: None)()
    if bat:
        m.add("lab_on_ac_power", 1 if bat.power_plugged else 0, "1 when on mains power")
        m.add("lab_battery_percent", bat.percent, "Battery charge")


def gpu(m):
    exe = shutil.which("nvidia-smi")
    if not exe:
        m.add("lab_gpu_up", 0, "1 when nvidia-smi answers")
        return
    try:
        out = subprocess.run([exe, "--query-gpu=" + ",".join(GPU_FIELDS), "--format=csv,noheader,nounits"],
                             capture_output=True, text=True, timeout=10, check=True,
                             # no console window flash when run hidden under pythonw on Windows
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except (subprocess.SubprocessError, OSError):
        m.add("lab_gpu_up", 0, "1 when nvidia-smi answers")
        return
    m.add("lab_gpu_up", 1, "1 when nvidia-smi answers")
    for row in out.strip().splitlines():
        idx, name, util, used, total, temp, power = [c.strip() for c in row.split(",")]
        lab = {"gpu": idx, "model": name}
        m.add("lab_gpu_util_percent", num(util), "GPU use, percent", **lab)
        m.add("lab_gpu_memory_used_bytes", (num(used) or 0) * 2**20, "VRAM in use", **lab)
        m.add("lab_gpu_memory_total_bytes", (num(total) or 0) * 2**20, "VRAM installed", **lab)
        m.add("lab_gpu_temp_celsius", num(temp), "GPU temperature", **lab)
        m.add("lab_gpu_power_watts", num(power), "GPU power draw", **lab)


def get_json(path):
    with urllib.request.urlopen(OLLAMA + path, timeout=5) as r:
        return json.load(r)


def ollama(m):
    try:
        version = get_json("/api/version").get("version", "?")
        tags = get_json("/api/tags").get("models", [])
        running = get_json("/api/ps").get("models", [])
    except (OSError, ValueError):
        m.add("lab_ollama_up", 0, "1 when Ollama answers")
        return
    m.add("lab_ollama_up", 1, "1 when Ollama answers", version=version)
    m.add("lab_ollama_models_installed", len(tags), "Models on disk")
    for t in tags:
        m.add("lab_ollama_model_size_bytes", t.get("size", 0), "Model file size", model=t["name"])
    m.add("lab_ollama_models_loaded", len(running), "Models in memory now")
    for r in running:
        lab = {"model": r["name"]}
        m.add("lab_ollama_model_vram_bytes", r.get("size_vram", 0), "Model bytes in VRAM", **lab)
        m.add("lab_ollama_model_memory_bytes", r.get("size", 0), "Model bytes in RAM+VRAM", **lab)


ALERTS_FILE = None


def ai_alerts(m):
    """Counts from aisec/detect.py output (Linux node only), so AI-abuse alerts reach Prometheus."""
    if not ALERTS_FILE:
        return
    try:
        with open(ALERTS_FILE, encoding="utf-8") as fh:
            alerts = json.load(fh)
    except (OSError, ValueError):
        m.add("lab_ai_detector_ok", 0, "1 when the AI-abuse detector output was readable")
        return
    m.add("lab_ai_detector_ok", 1, "1 when the AI-abuse detector output was readable")
    counts = {}
    for a in alerts:
        k = (a["rule"], a["severity"], a["title"])
        counts[k] = counts.get(k, 0) + 1
    for (rule, sev, title), n in counts.items():
        m.add("lab_ai_alerts", n, "AI-abuse alerts in the current proxy log", rule=rule, severity=sev, title=title)
    if alerts:
        m.add("lab_ai_alert_last_seen_timestamp", max(a["last"] for a in alerts), "Unix time of newest AI alert")


WAZUH_FILE = None


def wazuh(m):
    """Recent Wazuh alert counts from soc/wazuh_stats.py output (Linux node only)."""
    if not WAZUH_FILE:
        return
    try:
        with open(WAZUH_FILE, encoding="utf-8") as fh:
            w = json.load(fh)
        fresh = time.time() - os.path.getmtime(WAZUH_FILE) < 900
    except (OSError, ValueError):
        w, fresh = {}, False
    ok = bool(w.get("ok")) and fresh
    m.add("lab_wazuh_ok", int(ok), "1 when Wazuh stats are fresh and readable")
    if not ok:
        return
    m.add("lab_wazuh_alerts_15m", w["total_15m"], "Wazuh alerts in the last 15 minutes")
    m.add("lab_wazuh_high_alerts_15m", w["high_15m"], "Wazuh alerts of level 10+ in the last 15 minutes")
    for lvl, n in w.get("by_level", {}).items():
        m.add("lab_wazuh_alerts_by_level_15m", n, "Wazuh alerts by rule level, last 15 minutes", level=str(lvl))
    for agent, n in w.get("agents", {}).items():
        m.add("lab_wazuh_agent_alerts_15m", n, "Wazuh alerts per agent, last 15 minutes", agent=agent)
    for t in w.get("top", []):
        m.add("lab_wazuh_top_rule_15m", t["count"], "Most frequent Wazuh rules, last 15 minutes",
              rule=str(t["rule"]), level=str(t["level"]), desc=t["desc"])


def collect():
    m = Metrics()
    start = time.time()
    for part in (host, gpu, ollama, ai_alerts, wazuh):
        try:
            part(m)
        except Exception as exc:  # one broken probe must not hide the others
            m.add("lab_probe_error", 1, "1 when a probe failed", probe=part.__name__, error=type(exc).__name__)
    m.add("lab_scrape_seconds", time.time() - start, "Time to collect")
    m.add("lab_node_info", 1, "Node identity", node=NODE, os=platform.system())
    return m.text()


class Handler(BaseHTTPRequestHandler):
    token = None

    def do_GET(self):
        if self.path != "/metrics":
            self.send_error(404)
            return
        if self.token:
            got = self.headers.get("Authorization", "")
            if not hmac.compare_digest(got.encode(), f"Bearer {self.token}".encode()):
                self.send_error(401)
                return
        body = collect().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--listen", default="127.0.0.1:9500", help="host:port (never 0.0.0.0)")
    p.add_argument("--token-file")
    p.add_argument("--alerts-file", help="JSON written by aisec/detect.py (optional)")
    p.add_argument("--wazuh-file", help="JSON written by soc/wazuh_stats.py (optional)")
    a = p.parse_args()
    global ALERTS_FILE, WAZUH_FILE
    ALERTS_FILE = a.alerts_file
    WAZUH_FILE = a.wazuh_file
    host_, port = a.listen.rsplit(":", 1)
    if host_ in ("0.0.0.0", "", "::"):
        p.error("bind to one specific address")
    if a.token_file:
        Handler.token = open(a.token_file, encoding="utf-8").read().strip()
    psutil.cpu_percent(interval=None)  # prime the CPU counter
    ThreadingHTTPServer((host_, int(port)), Handler).serve_forever()


if __name__ == "__main__":
    main()
