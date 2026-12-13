@echo off
rem Starts the Cyber-AI Lab exporter on the Tailscale address only.
cd /d "%~dp0.."
start "" /b .venv\Scripts\pythonw.exe exporter\labexporter.py --listen %WINDOWS_TS_IP%:9500 --token-file secrets\exporter-token.txt
