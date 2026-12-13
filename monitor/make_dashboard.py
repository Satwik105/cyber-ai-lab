"""Generate the Grafana dashboard JSON for the Lab Monitor (keeps the JSON reviewable as code)."""
import json
from pathlib import Path

DS = {"type": "prometheus", "uid": "prom"}
panels, y = [], 0


def panel(title, kind, exprs, w=12, h=8, unit=None, legend="{{node}}", extra=None):
    global y
    x = sum(p["gridPos"]["w"] for p in panels if p["gridPos"]["y"] == y)
    if x + w > 24:
        y += h
        x = 0
    p = {"id": len(panels) + 1, "title": title, "type": kind, "datasource": DS,
         "gridPos": {"x": x, "y": y, "w": w, "h": h},
         "targets": [{"refId": chr(65 + i), "expr": e, "legendFormat": legend, "datasource": DS}
                     for i, e in enumerate(exprs)],
         "fieldConfig": {"defaults": {"unit": unit} if unit else {}, "overrides": []},
         "options": {}}
    if extra:
        p.update(extra)
    panels.append(p)


def row():
    global y
    y += max((p["gridPos"]["h"] for p in panels if p["gridPos"]["y"] == y), default=0)


stat_opts = {"options": {"colorMode": "background", "reduceOptions": {"calcs": ["lastNotNull"]}}}
panel("Node up", "stat", ['up{job="lab"}'], w=6, h=4, extra={
    **stat_opts, "fieldConfig": {"defaults": {"mappings": [{"type": "value", "options": {
        "0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}]}, "overrides": []}})
panel("Ollama up", "stat", ["lab_ollama_up"], w=6, h=4, extra={
    **stat_opts, "fieldConfig": {"defaults": {"mappings": [{"type": "value", "options": {
        "0": {"text": "DOWN", "color": "red"}, "1": {"text": "UP", "color": "green"}}}]}, "overrides": []}})
panel("Models loaded now", "stat", ["lab_ollama_models_loaded"], w=6, h=4, extra=stat_opts)
panel("Firing alerts", "stat", ['count(ALERTS{alertstate="firing"}) or vector(0)'], w=6, h=4,
      legend="alerts", extra=stat_opts)
row()
panel("CPU %", "timeseries", ["lab_cpu_percent"], unit="percent")
panel("RAM used", "timeseries", ["lab_memory_used_bytes / lab_memory_total_bytes * 100"], unit="percent")
row()
panel("GPU use %", "timeseries", ["lab_gpu_util_percent"], unit="percent")
panel("VRAM used", "timeseries", ["lab_gpu_memory_used_bytes"], unit="bytes")
row()
panel("GPU temperature", "timeseries", ["lab_gpu_temp_celsius"], unit="celsius")
panel("GPU power", "timeseries", ["lab_gpu_power_watts"], unit="watt")
row()
panel("Loaded models (VRAM)", "table", ["lab_ollama_model_vram_bytes"], w=12, unit="bytes",
      legend="{{node}} {{model}}", extra={"targets": [{"refId": "A", "expr": "lab_ollama_model_vram_bytes",
                                                      "format": "table", "instant": True, "datasource": DS}]})
panel("Installed models", "table", ["lab_ollama_model_size_bytes"], w=12, unit="bytes",
      extra={"targets": [{"refId": "A", "expr": "lab_ollama_model_size_bytes", "format": "table",
                          "instant": True, "datasource": DS}]})
row()
panel("AI requests / min (Linux proxy)", "timeseries",
      ['sum by (code) (rate(caddy_http_requests_total[5m])) * 60'], legend="HTTP {{code}}")
panel("AI request latency p95 (Linux proxy)", "timeseries",
      ['histogram_quantile(0.95, sum by (le) (rate(caddy_http_request_duration_seconds_bucket[5m])))'],
      unit="s", legend="p95")
row()
panel("AI-abuse alerts (current proxy log)", "table", ["lab_ai_alerts"], w=24, h=7,
      extra={"targets": [{"refId": "A", "expr": "lab_ai_alerts", "format": "table", "instant": True,
                          "datasource": DS}]})
row()
panel("Disk free", "bargauge", ["lab_disk_free_bytes"], unit="bytes", legend="{{node}} {{mount}}")
panel("Swap used", "timeseries", ["lab_swap_used_bytes"], unit="bytes")

dash = {"uid": "cyber-ai-lab", "title": "Cyber-AI Lab Monitor", "timezone": "browser",
        "refresh": "30s", "time": {"from": "now-6h", "to": "now"}, "schemaVersion": 39,
        "tags": ["lab"], "panels": panels}
out = Path(__file__).parent / "grafana" / "dashboards" / "lab.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(dash, indent=1))
print(f"{len(panels)} panels -> {out}")
