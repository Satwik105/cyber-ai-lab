# Red team: AI proxy detections (AI-001..006, SIEMLAB-020..024)

Date: 2026-12-10. Scope: `aisec/detect.py`, `aiproxy/Caddyfile` (Caddy 2.10.0, host network), Sigma `siemlab_02*.yml`.
Method: I fed crafted `Req` sequences into the real `detect()` function (harness kept in the session scratchpad, not the repo). For Sigma I emulated the rules, using Sigma's case-insensitive string matching. The Caddy and Ollama behaviour below comes from reading their matcher and router semantics. I did not test it against the live proxy.

Verified column: **yes** = reproduced against `detect.py` or the rule text; **partly** = log-side miss reproduced, server behaviour inferred; **no** = reasoning only.

## Structural weaknesses (read first)

1. **Every client appears as 127.0.0.1.** The proxy binds loopback and there are no `trusted_proxies`, so `c-ip` has one value. In practice "per client" means "per User-Agent", and a User-Agent is a string the attacker picks.
2. **Ollama is also on loopback, at 127.0.0.1:11434.** Any local process that can reach the proxy can reach Ollama directly, with no token and no log entry, and none of these rules sees it. This is the biggest gap. The other evasions only matter for an attacker who has to go through the proxy.
3. **One shared bearer token.** A request from `lab-delegate/1` and a stolen-token request look the same in the log.

## Evasions

| # | Evasion | Rules affected | Verified | Fix |
|---|---|---|---|---|
| 1 | Call Ollama directly on :11434 | all | no (by config) | Put Ollama in a network namespace or container reachable only by Caddy; alert on any :11434 connection not from Caddy (auditd/eBPF) |
| 2 | Spoof `User-Agent: lab-delegate/1`: 1,000 fast `/api/chat` calls, 0 alerts | AI-004, AI-006, SIEMLAB-023 | yes | Identity per token, not per UA (P1) |
| 3 | `lab-delegate/anything` passes the Sigma `startswith`. Python only fires a low AI-006 | SIEMLAB-023 | yes | Match exact values; better, key on the token |
| 4 | Rotate UA every 19 guesses: 1,000 bad tokens, 0 alerts | AI-002, SIEMLAB-021 | yes | Add a global 401-rate rule that ignores the UA |
| 5 | Guess one token every ≥3.2 s (18/min, about 26k/day per UA) | AI-002, SIEMLAB-021 | yes | Add a long-window count (e.g. ≥100 401s in 1 h) |
| 6 | Recon with a new UA per path, or ≤2 paths per 5 min | AI-001, SIEMLAB-020 | yes | Global distinct-path count; one 401 on a "scanner path" (`/api/tags`, `/v1/models`, `/api/ps`) from a never-seen UA |
| 7 | One inference call every ≥34 s (about 2,540/day per UA) | AI-004, SIEMLAB-023 | yes | Daily volume and token-volume rules (N2) |
| 8 | Rotate UA every 9 calls: 1,000 calls give no AI-004, only 112 low AI-006 alerts | AI-004, SIEMLAB-023 | yes | Fire on a burst of AI-006 (≥3 new UAs in 10 min); count globally |
| 9 | Few requests, lots of GPU: `stream:true`, `num_predict:-1`, large `num_ctx`, runs up to 15 min. Counts as one event | AI-004, SIEMLAB-023 | yes (rules count requests only) | Alert on `duration` and response `size`; cap `num_predict` and `num_ctx` |
| 10 | `/v1/responses` (and future Ollama endpoints) are missing from Python `INFERENCE` | AI-004 | yes | Use a `/v1/` prefix as Sigma does, minus `/v1/models` |
| 11 | Mgmt path variants `//api/pull`, `/./api/pull`, `/x/../api/pull`, `/api/%70ull`, `/api%2Fpull`. Caddy 2.10 still blocks them (it unescapes and cleans), but the log `uri` is raw, so nothing fires | AI-003, SIEMLAB-022 | partly | Normalise the path before matching (unquote, collapse `//`, resolve `.`/`..`, lowercase). Also alert on **any 403** from the proxy, since only `@mgmt` returns 403 |
| 12 | `/API/PULL`: Caddy blocks it (case-insensitive), Python misses it, Sigma catches it | AI-003 | yes | Lowercase before `startswith` |
| 13 | `/api/pull/` (trailing slash) is not blocked by Caddy's exact match. Gin redirects it to `/api/pull`, which is then blocked. Detected either way | AI-003 | partly | Change the matcher to `path /api/pull* ...` to close the gap |
| 14 | HTTP method tricks (HEAD/GET/PUT to mgmt) | none | yes | Neither the proxy nor the rule checks the method, so these give no evasion |
| 15 | Body of 999,999 B gets no alert. 1 MB is about 250k tokens, far more than the model's context, so stuffing and exfiltration work under the line | AI-005, SIEMLAB-024 | yes | Lower the threshold to about 256 KB for single events; add a sum of `bytes_read` per hour |
| 16 | Split data across many small bodies | AI-005, SIEMLAB-024 | yes (single-event rule) | Volume rule (N2) |
| 17 | AI-006 learns by UA alone, so a known UA from a new source stays silent | AI-006 | yes (`10.9.9.9` + `lab-delegate/1`, 0 alerts) | Learn on (token, source), see N3 |
| 18 | No Sigma version of AI-006 exists, so the SIEM never sees new clients | SIEM | yes | Write SIEMLAB-025 |
| 19 | Query-string padding (`?a=1`, `?a=2`) inflates `cs-uri-stem` distinct counts if the field mapping keeps the query, which causes false positives, not evasion | SIEMLAB-020 | no | Map `cs-uri-stem` to the path without the query |

## Prioritised improvements

**P1. Per-client tokens in Caddy (highest value).** Issue one token per tool and map it to a name with a `map {header.Authorization} {client_id}` block. Add the name to the log with `log_append client_id {client_id}`, and reject unknown tokens. Then key every rule on `client_id` instead of UA. This fixes #2, #3, #8 and #17, and a leaked token can be revoked without breaking every client. Tradeoff: tokens to rotate and store per tool. False-positive risk: none added.

**P2. Close the direct path to Ollama.** Run Ollama with its API on a Unix socket or inside a Docker network that only the Caddy container shares, or add a firewall rule that drops :11434 for everything except Caddy's UID (`iptables -m owner`). Tradeoff: the exporter and `ollama` CLI need another route, either the proxy or `docker exec`. Without this step, every rule can be bypassed.

**P3. Rate limits at the proxy.** Standard Caddy does not ship rate limiting. Build with `caddy-ratelimit` (xcaddy) and limit 401s per IP and inference calls per `client_id`. Also cap `request_body max_size` at about 512 KB. Tradeoff: a custom image to maintain; long-document jobs need their own token with a higher limit. False-positive risk: legitimate batch jobs get throttled, not alerted on.

**P4. Rule logic fixes.**
- Normalise paths in `load()` and in the Sigma field pipeline (#11, #12).
- Add an **"any 403"** rule. On this proxy a 403 always means a mgmt attempt, so it catches every encoding variant. False-positive risk: very low.
- Add global, UA-free versions of AI-001 and AI-002, plus a 1-hour window (#4–#6). False-positive risk: a misconfigured tool retrying in a loop, which is worth knowing about anyway.
- Make `KNOWN_CLIENTS` matching consistent between Python and Sigma. Neither should trust a UA prefix.
- Use the `/v1/` prefix for inference.

## New detections

| ID | Logic | False-positive risk / tradeoff |
|---|---|---|
| N1 Burst of new clients | ≥3 AI-006 alerts in 10 min | Low. A lab rebuild can trigger it, so suppress during change windows |
| N2 Sustained volume | Per `client_id`: Σ `duration` > 30 min/h, Σ `bytes_read` > 5 MB/h, or > 500 calls/day; vs a 7-day baseline | Medium. Batch jobs (delegation tests) look the same, so baseline per client |
| N3 New source for a known client | `client_id` or UA seen from a new source IP or ASN | Meaningless while everything is loopback. Enable once the proxy is reachable over the LAN |
| N4 Off-hours use | Inference outside the hours each client is normally active (learned) | Medium-high in a home lab; scheduled jobs need allow-listing. Keep it low severity |
| N5 Long generation | Single request `duration` > 5 min or response `size` > 1 MB | Low-medium. Very long legitimate answers are rare on a 3B model |
| N6 Tokens per minute | Parse `eval_count` from Ollama's final response (needs a response-logging sidecar, since Caddy does not log bodies) | Most accurate cost signal, but more engineering and the logs may hold sensitive output |
| N7 Direct-upstream access | Any :11434 connection whose source is not Caddy | Near zero once P2 is done |

## Bottom line

The rules catch the simulator because the simulator sends noisy, honest User-Agents. A competent attacker with the token sets `User-Agent: lab-delegate/1`, or skips the proxy and talks to :11434, and nothing fires. Do P1 and P2 first. Everything else is tuning.
