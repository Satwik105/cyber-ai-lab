# Phase 1: register the SOC lab VMs in VirtualBox on Windows, on an ISOLATED internal network.
# Not run automatically. Review, then run in a normal (non-admin) PowerShell:
#   powershell -ExecutionPolicy Bypass -File create-soc-vms.ps1
#
# Network design:
#   intnet "siemlab" (192.168.56.0/24): Kali .10, Metasploitable .20, SIEM .30. VirtualBox internal networks
#   have no host adapter and no route to Windows, your home LAN or Tailscale, so the vulnerable target can't
#   reach anything else. Needs no admin rights (unlike host-only adapters).
#   Only Kali gets a second NIC (NAT) for updates. Turn it off during exercises: VBoxManage modifyvm kali --nic2 none
$ErrorActionPreference = "Stop"
$vbox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$images = "%USERPROFILE%\LabImages"
$net = "siemlab"

function Test-Vm($name) { (& $vbox list vms) -match "^`"$name`"" }

# --- Kali (verified 2026.3 image, extracted to LabImages\kali) ---
$kaliVbox = Get-ChildItem -Recurse "$images\kali" -Filter *.vbox | Select-Object -First 1
if (-not $kaliVbox) { throw "Kali .vbox not found under $images\kali" }
if (-not (Test-Vm "kali")) {
    & $vbox registervm $kaliVbox.FullName
    $orig = ((& $vbox list vms) | Select-String "kali-linux" | Select-Object -First 1).ToString().Split('"')[1]
    & $vbox modifyvm $orig --name "kali"
}
& $vbox modifyvm "kali" --memory 2048 --cpus 2 --nic1 intnet --intnet1 $net --nic2 nat `
    --clipboard-mode disabled --drag-and-drop disabled

# --- Metasploitable 2 (download separately; see README) ---
$msVmdk = Get-ChildItem -Recurse "$images\metasploitable" -Filter *.vmdk -ErrorAction SilentlyContinue | Select-Object -First 1
if ($msVmdk -and -not (Test-Vm "metasploitable")) {
    & $vbox createvm --name "metasploitable" --ostype Ubuntu --register
    & $vbox modifyvm "metasploitable" --memory 512 --cpus 1 --nic1 intnet --intnet1 $net `
        --audio-driver none --usb off --clipboard-mode disabled
    & $vbox storagectl "metasploitable" --name IDE --add ide
    & $vbox storageattach "metasploitable" --storagectl IDE --port 0 --device 0 --type hdd --medium $msVmdk.FullName
    & $vbox snapshot "metasploitable" take "clean" --description "Pristine target, restore after each exercise"
} elseif (-not $msVmdk) {
    Write-Warning "Metasploitable disk not found in $images\metasploitable - skipped"
}

# --- SIEM VM: created later (Wazuh or Splunk Free); needs ~6 GB RAM, so only one at a time ---
& $vbox list vms
Write-Host "Static IPs inside the VMs: Kali 192.168.56.10/24, Metasploitable 192.168.56.20/24, SIEM 192.168.56.30/24"
