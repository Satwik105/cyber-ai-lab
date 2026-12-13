# Undo harden-windows.ps1 from its newest backup. Run in an ADMIN PowerShell.
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$bk = Get-ChildItem $here -Directory -Filter 'backup-*' | Sort-Object Name | Select-Object -Last 1
if (-not $bk) { throw 'No backup found' }
"Restoring from $($bk.FullName)"
auditpol /restore /file:"$($bk.FullName)\auditpol.csv" | Out-Null
Get-ChildItem $bk.FullName -Filter *.reg | ForEach-Object { cmd /c "reg import `"$($_.FullName)`" >nul 2>&1" }
# Values the hardening created where none existed before
foreach ($v in @(
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoDriveTypeAutoRun'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer', 'NoAutorun'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'NoAutoplayfornonVolume'),
    @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled'),
    @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation', 'AllowInsecureGuestAuth'),
    @('HKLM:\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy'))) {
    $saved = Get-Content "$($bk.FullName)\*.reg" -Raw -ErrorAction SilentlyContinue
    if ($saved -notmatch [regex]::Escape("`"$($v[1])`"")) { Remove-ItemProperty -Path $v[0] -Name $v[1] -ErrorAction SilentlyContinue }
}
net accounts /lockoutthreshold:10 /lockoutduration:10 /lockoutwindow:10 | Out-Null
Import-Csv "$($bk.FullName)\firewall.csv" | ForEach-Object {
    Set-NetFirewallProfile -Name $_.Name -LogBlocked $_.LogBlocked -LogAllowed $_.LogAllowed -LogMaxSizeKilobytes $_.LogMaxSizeKilobytes
}
'Restored. Account lockout set back to 10 attempts / 10 minutes (the values before hardening).'
Read-Host 'Press Enter to close'
