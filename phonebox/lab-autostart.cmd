@echo off
rem Cyber-AI lab: tunnel to the Linux node + PhoneBox bridge (started at login)
start "LabMonitor tunnel" /min ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L 127.0.0.1:3000:127.0.0.1:3000 -L 127.0.0.1:9090:127.0.0.1:9090 -L 127.0.0.1:5601:127.0.0.1:5601 labuser@%LINUX_TS_IP%
start "" pythonw "%USERPROFILE%\Projects\cyber-ai-lab\phonebox\lab_push.py"
