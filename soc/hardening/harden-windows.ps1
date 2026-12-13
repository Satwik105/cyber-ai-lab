# CIS-based hardening for the Windows lab laptop (Windows 11 Home). Run in an ADMIN PowerShell:
#   powershell -ExecutionPolicy Bypass -File %USERPROFILE%\Projects\cyber-ai-lab\soc\hardening\harden-windows.ps1
# Backs up current settings first (backup-<time>\), and undo-windows.ps1 restores them.
# Already compliant on this PC (not changed): LSASS protection (RunAsPPL=2), Remote Desktop host (not on Home).
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this in an administrator PowerShell' }

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$bk = Join-Path $here ("backup-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory $bk | Out-Null
auditpol /backup /file:"$bk\auditpol.csv" | Out-Null
net accounts > "$bk\net-accounts.txt"
Get-NetFirewallProfile | Select-Object Name, LogBlocked, LogAllowed, LogMaxSizeKilobytes |
    Export-Csv "$bk\firewall.csv" -NoTypeInformation
$keys = @{
    'explorer-policies' = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
    'win-explorer'      = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer'
    'audit-cmdline'     = 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
    'lanman'            = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation'
    'lsa'               = 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa'
}
foreach ($k in $keys.GetEnumerator()) {
    # A key that does not exist yet is fine: there is nothing to back up for it.
    cmd /c "reg export `"$($k.Value)`" `"$bk\$($k.Key).reg`" /y >nul 2>&1"
}
"Backup saved to $bk"

function Set-Dword($path, $name, $value) {
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
    New-ItemProperty -Path $path -Name $name -Value $value -PropertyType DWord -Force | Out-Null
}

# 1. Account lockout: 5 wrong passwords -> locked 15 min (stops password guessing).
#    Windows Hello PIN has its own separate limit, so normal unlocking is unaffected.
net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15 | Out-Null
'1. Account lockout: 5 attempts, 15 minutes'

# 2. Audit policy (feeds Wazuh): record program starts WITH command lines, logons, account and policy changes.
Set-Dword 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1
$audit = @{
    'Process Creation'               = '/success:enable'
    'Credential Validation'          = '/success:enable /failure:enable'
    'User Account Management'        = '/success:enable /failure:enable'
    'Security Group Management'      = '/success:enable'
    'Group Membership'               = '/success:enable'
    'Account Lockout'                = '/failure:enable'
    'Other Logon/Logoff Events'      = '/success:enable /failure:enable'
    'Special Logon'                  = '/success:enable'
    'Removable Storage'              = '/success:enable /failure:enable'
    'Audit Policy Change'            = '/success:enable'
    'Authentication Policy Change'   = '/success:enable'
    'Authorization Policy Change'    = '/success:enable'
    'MPSSVC Rule-Level Policy Change'= '/success:enable /failure:enable'
    'Sensitive Privilege Use'        = '/success:enable /failure:enable'
    'Security System Extension'      = '/success:enable'
    'Plug and Play Events'           = '/success:enable'
}
foreach ($a in $audit.GetEnumerator()) {
    $out = cmd /c "auditpol /set /subcategory:`"$($a.Key)`" $($a.Value) 2>&1"
    if ($LASTEXITCODE -ne 0) { "   skipped '$($a.Key)': $out" }
}
'2. Audit policy: process creation (with command lines), logons, accounts, policy changes'

# 3. Autoplay off for all drives (USB malware).
Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255
Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1
Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' 'NoAutoplayfornonVolume' 1
'3. Autoplay and AutoRun disabled'

# 4. Firewall logging of blocked and allowed connections, 16 MB per profile.
Set-NetFirewallProfile -All -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 16384
'4. Firewall logging on (%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log)'

# 5. No insecure guest SMB logons (unauthenticated file shares).
Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' 'AllowInsecureGuestAuth' 0
'5. Insecure guest SMB logons disabled'

''
'Done. Process-creation events (ID 4688) now reach Wazuh. Wazuh re-scans within 12 hours;'
'to rescan now, restart the agent:  Restart-Service WazuhSvc'
Restart-Service WazuhSvc -ErrorAction SilentlyContinue
Read-Host 'Press Enter to close'
