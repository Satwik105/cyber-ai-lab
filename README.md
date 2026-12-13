# Cyber-AI Lab

A two-laptop home lab: a local AI server behind an authenticated proxy, a Wazuh SIEM with agents on both machines, Prometheus and Grafana monitoring, and three security experiments (prompt injection against an AI triage assistant, detection-as-code testing, and detecting attacks on the AI server itself).

Start with `FINDINGS.md` (results and lessons), then `docs/` for the red-team write-up and security scores.

## Placeholders

Personal addresses were replaced before publishing. Substitute your own before running any script:

| Placeholder | Meaning |
|---|---|
| `<LINUX_TS_IP>` | Tailscale IP of the Linux server (scripts read the `LINUX_TS_IP` environment variable) |
| `<WINDOWS_TS_IP>` | Tailscale IP of the Windows workstation (scripts read `WINDOWS_TS_IP`) |
| `labuser` | login user on the Linux server |
| `<DISK_UUID>` | UUID of the extra data disk |
| `%USERPROFILE%` | the Windows user's home folder |

Secrets (tokens, Wazuh passwords) are never stored in the repo; they live in an ignored `secrets/` folder.

Related: the prompt-injection experiment is its own repo, `poisoned-analyst`.

## How this was built

This lab is a human and AI collaboration. The owner set the goals, the constraints (private network only, key-only SSH, nothing exposed publicly, no change without approval), and made every decision that touched the machines: they ran each `sudo` step, approved every install, and chose the SIEM, the dashboards and what was published. Claude (Anthropic's AI assistant, via Claude Code) wrote most of the code and drafts, ran the experiments, and proposed the designs and fixes. The owner reviewed the results and directed the next step.

Claude is credited as a co-author in the commit history. The experiment numbers come from the scripts in this repo and can be re-run; the limits are listed in `FINDINGS.md`.
