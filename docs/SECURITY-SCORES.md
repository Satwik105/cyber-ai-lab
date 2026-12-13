# Security scores: first Wazuh scan (10 Dec 2026)

Wazuh's Security Configuration Assessment (SCA) compares each laptop to a CIS benchmark: an industry checklist of
hardened settings. Scores are the share of applicable checks that pass.

| Laptop | Benchmark | Score | Passed | Failed | Not applicable |
|---|---|---|---|---|---|
| WIN (windows-node) | CIS Microsoft Windows 11 Enterprise v3.0.0 | **25%** | 122 | 351 | 9 |
| LNX (linux-node) | CIS Ubuntu Linux 24.04 LTS v1.0.0 | **49%** | 121 | 124 | 34 |

## After hardening

| Laptop | Before | After | Script |
|---|---|---|---|
| WIN | 25% (122 passed) | **30%** (142 passed, 331 failed); re-scanned 14:37 UTC | `soc/hardening/harden-windows.ps1` (run 10 Dec; undo: `undo-windows.ps1`) |
| LNX | 49% (121 passed) | **54%** (134 passed, 111 failed); re-scanned 14:57 UTC | `~/cyber-ai-lab/hardening/harden-linux.sh` (run 10 Dec; undo: `undo-linux.sh`) |

Linux changes: sshd MaxAuthTries 4, LoginGraceTime 60, ClientAlive 300x3, MaxStartups, LogLevel VERBOSE; apparmor-utils; core dumps restricted; ufw loopback rules; cron permissions. Avahi left on.
Windows changes: lockout after 5 attempts for 15 min; process-creation auditing with command lines (event 4688) plus logon, account and policy-change auditing; Autoplay off; firewall logging; no insecure guest SMB.
Already compliant before the script: LSASS RunAsPPL=2. Not applicable on Windows 11 Home: the RDP host and Credential Guard.

## How to read this

These scores are low, but that's normal for personal laptops. The Windows benchmark is written for
**company-managed** PCs, so many of its checks assume Active Directory, BitLocker recovery escrow, password
backup to a domain controller, 24-password history and similar. Those checks don't fit a home laptop, but they still count as failures.
Low scores are expected on personal machines that have never been hardened.

The aim is not 100%. Fix the checks that block real attacks on these machines and accept the rest, writing down why.
Re-scans run automatically every 12 hours, so fixes show up in the score.

## Fixes worth doing

### Windows (needs admin)

| Priority | Check | Why it matters here |
|---|---|---|
| 1 | Account lockout threshold (5–10 failed attempts) | Stops password guessing against your account |
| 2 | Audit Process Creation, with command lines | Records every program started. Most SOC detections and Project D (Sysmon + KQL) depend on it |
| 3 | Remote Desktop services disabled (if you don't use RDP) | Removes a common way in |
| 4 | LSASS as a protected process, Credential Guard | Blocks credential-dumping tools such as Mimikatz |
| 5 | Turn off Autoplay for all drives | Stops USB-borne malware from running on insert |
| 6 | Firewall logging of dropped packets | Gives Wazuh evidence of blocked connection attempts |

### Linux (needs sudo)

| Priority | Check | Why it matters here | Note |
|---|---|---|---|
| 1 | sshd `MaxAuthTries`, `LoginGraceTime`, `ClientAliveInterval` | Limits SSH guessing and drops dead sessions | Safe: login is already key-only |
| 2 | AppArmor profiles in enforce mode | Confines services if they are compromised | Check `aa-status` first |
| 3 | Core dumps restricted | Crash dumps can contain passwords and tokens | |
| 4 | Firewall default-deny confirmed (`ufw status verbose`) | The scan could not confirm the default policy | |
| 5 | Avahi (mDNS) disabled if unused | Advertises the laptop on the local network | |

## Checks to leave alone (with reasons)

- **Linux `sshd DisableForwarding`:** the lab's dashboard tunnel uses SSH port forwarding. Turning it on would cut
  off Grafana, Prometheus and Wazuh from the Windows laptop. Accept this risk: SSH is key-only and reachable only
  from the hotspot subnet and Tailscale.
- **Separate partitions for /tmp, /var/tmp and /var/log/audit:** these need the disk repartitioned. They give little
  benefit on a single-user lab node.
- **AppArmor "all profiles enforcing":** reviewed on 10 Dec. Ubuntu 24.04 ships 91 `flags=(unconfined)` profiles
  (browsers, VS Code, Discord, Claude desktop and others) whose only job is to grant user-namespace access. Enforcing them would break those apps.
  The only complain-mode profiles are `sssd` (installed, inactive, no config) and `transmission` (not installed), so switching them gains nothing.
  Lab containers already run under Docker's enforced `docker-default` profile. Ollama now has its own profile (`soc/apparmor/`), ENFORCING since 12 Dec (server and runner both "ollama (enforce)"). Generation and 100% GPU verified; only benign denials remain (nvidia-caps mkdir, gdb/lldb exec), now silenced by deny rules.
- **Bootloader password, login banners:** low value for a laptop that only you use.
- **Windows BitLocker recovery to AD, password backup directory, password history 24 or more, 30-day password age:**
  these are written for company-managed PCs and don't apply to a personal laptop. Turning BitLocker itself on is still worth considering.

## Where to see it

In the Wazuh dashboard (https://127.0.0.1:5601), open **Agents**, pick a laptop and open **Configuration Assessment**. Each
failed check shows its rationale and the exact fix.
