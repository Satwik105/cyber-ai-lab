# Install the Wazuh agent on this PC and register it with the Linux lab manager over Tailscale.
# Needs admin. The registration password is read from secrets\wazuh.env at run time.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$msi = Join-Path $here 'wazuh-agent-4.14.11-1.msi'
$envFile = Join-Path $here '..\..\secrets\wazuh.env'
$log = Join-Path $here 'install.log'

if ((Get-AuthenticodeSignature $msi).Status -ne 'Valid') { throw 'MSI signature is not valid' }
$pw = ((Get-Content $envFile) -match '^WAZUH_ENROLL_PASSWORD=' | Select-Object -First 1).Split('=', 2)[1]
if (-not $pw) { throw 'WAZUH_ENROLL_PASSWORD not found' }

# No /l*v log: a verbose MSI log would record the registration password.
$args = @('/i', "`"$msi`"", '/q',
  "WAZUH_MANAGER=$env:LINUX_TS_IP",
  "WAZUH_REGISTRATION_SERVER=$env:LINUX_TS_IP",
  "WAZUH_REGISTRATION_PASSWORD=$pw",
  'WAZUH_AGENT_NAME=windows-node')
$p = Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru
"msiexec exit code: $($p.ExitCode)"
Start-Service WazuhSvc
Start-Sleep 5
Get-Service WazuhSvc | Format-Table Name, Status -AutoSize
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 8
Read-Host 'Done. Press Enter to close'
