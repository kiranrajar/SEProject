# RiskByte

Self-hosted SOC agent. It ingests your logs, detects attacks across the MITRE ATT&CK chain, scores and explains every alert with evidence,
proposes a first response for the riskiest ones, and keeps a signed, tamper-evident record of every decision.
CPU-only. No cloud APIs, no external fonts or CDNs.

## Run

    docker compose up -d --build        # then open http://localhost:8000

First visit shows setup: create the admin, scan the QR code with an authenticator app, save the recovery codes.
Then press **Load sample data** on the overview to see the agent work on a realistic incident.

Optional local LLM (small model, CPU) for free-form questions and second-opinion summaries:

    docker compose --profile ai up -d
    docker compose exec ollama ollama pull qwen2.5:1.5b

Without Docker:

    pip install -r requirements.txt
    RB_INSECURE_DEV=1 uvicorn app.main:app      # plain http for local testing only

Use HTTPS in any real deployment and remove `RB_INSECURE_DEV` (that switches on the `__Host-` Secure cookie).

Tests: `pip install pytest httpx && RB_RSA_BITS=2048 pytest tests`

## Deploy on Vercel (demo mode)

Vercel runs RiskByte as a serverless function. It has no permanent disk: the database lives in `/tmp` and is wiped whenever Vercel
recycles an instance (usually after some idle time). So on Vercel the admin account is created from environment variables on every
fresh start, and the sample incident can be reloaded automatically. Alerts, notes, uploads and the audit log do **not** survive a reset.
For real use, run the Docker image on a host with a persistent volume (Railway, Render, Fly.io, a VPS).

1. Make an authenticator key: `python scripts/new_totp_secret.py you@example.com`. It prints the key and saves `riskbyte-authenticator-qr.svg`: open that file and scan it with your authenticator app, then delete it.
2. In Vercel: **Add New → Project →** import this repo. Framework preset: **Other**. Leave build settings empty.
3. Add environment variables:

   | Name | Value |
   |---|---|
   | `RB_ADMIN_EMAIL` | your email |
   | `RB_ADMIN_PASSWORD` | 12+ characters |
   | `RB_ADMIN_TOTP` | the key from step 1 |
   | `RB_DEMO_DATA` | `1` to load the sample incident on every fresh start |
   | `RB_RSA_BITS` | `2048` (faster cold starts) |

4. Deploy, open the URL and sign in with your email, password and the 6-digit code.

Vercel limits uploads to about 4.5 MB per request and has no local LLM, so the optional AI features report that the model is unavailable.

## What the agent does

| Stage | What happens |
|---|---|
| Ingest | JSON / NDJSON, CSV, syslog, Suricata EVE, Zeek JSON, Windows event JSON, nginx/Apache access logs, `.gz` and `.zip`. Unreadable lines are reported, never silently dropped. Timestamps are normalised for the timeline. |
| Detect | Brute force, password spraying, login success after failures, SQL injection, Log4Shell, path traversal, command injection, XSS, scanner user-agents, content discovery (404 floods), port scans, failed sudo, new local accounts, encoded PowerShell, cleared security logs, IDS alerts, Zeek notices, watchlist (IOC) matches. Repeat matches merge into one alert. |
| Triage | Every alert gets a 0–100 risk score with the reasons behind it, a verdict, a plain-language narrative citing evidence IDs (`[E123]`), a MITRE technique and tactic, and a recommended playbook. |
| Respond | For risk 85+ the agent proposes block IP / isolate host / disable account. It never proposes blocking an internal address. A person approves with a fresh MFA code. |
| Ask | The Agent page answers questions from your data: "what should I do first?", an IP, `alert #12`, `user root`, `T1110`, top attackers, pending approvals. Unmatched questions go to the optional local LLM, otherwise to a log search. |

## Security that is real

Argon2id passwords, mandatory TOTP (RFC 6238) with single-use recovery codes and replay protection, HttpOnly SameSite=Strict session cookie (no tokens in JS),
CSRF header, lockout after 5 failures, RBAC (admin / analyst / viewer), strict CSP (no inline scripts or styles), zip path-traversal and size limits,
RSA-4096 signed SHA-256 audit chain with append-only triggers, a verify button and signed export.

## Not built yet (be honest with customers)

Approving an action only **records** the signed decision: there is no firewall / EDR / directory integration yet, and the UI says so.
Also missing: live Wazuh / Suricata / Zeek / TheHive / Splunk connectors, syslog/webhook receivers, credential encryption (no secrets are stored yet),
security scanners (bandit / pip-audit not yet run), independent pentest. The optional AI is a small CPU model: slower and less accurate than large models.
