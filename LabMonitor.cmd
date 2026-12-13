@echo off
rem Opens the Cyber-AI Lab Monitor (Grafana on the Linux node) through an SSH tunnel.
rem Nothing is exposed on the network: Grafana listens on the Linux node's loopback only.
echo Opening tunnel to the Linux node over Tailscale...
start "LabMonitor tunnel (close to disconnect)" ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:3000:127.0.0.1:3000 -L 127.0.0.1:9090:127.0.0.1:9090 labuser@%LINUX_TS_IP%
timeout /t 3 >nul
start "" http://127.0.0.1:3000/d/cyber-ai-lab
echo Login: admin / password in %~dp0secrets\grafana-admin.txt
