# RiskByte

Self-hosted SOC agent. It ingests your logs, detects attacks across the MITRE ATT&CK chain, scores and explains every alert with evidence,
proposes a first response for the riskiest ones, and keeps a signed, tamper-evident record of every decision.
CPU-only. No cloud APIs, no external fonts or CDNs.

## Run

    docker compose up -d --build        # then open http://localhost:8000

First visit shows sign-up: the first account becomes the organisation's administrator. Others sign up as analysts who see only their own data.
New workspaces start on the Free plan; paid plans lift its limits (see **Subscriptions** below).

Optional local LLM (small model, CPU) for free-form questions and second-opinion summaries:

    docker compose --profile ai up -d
    docker compose exec ollama ollama pull qwen2.5:1.5b

Without Docker:

    pip install -r requirements.txt
    RB_INSECURE_DEV=1 uvicorn app.main:app      # plain http for local testing only

Use HTTPS in any real deployment and remove `RB_INSECURE_DEV` (that switches on the `__Host-` Secure cookie).

Tests: `pip install pytest httpx && RB_RSA_BITS=2048 pytest tests`

## Deploy on Vercel

Vercel runs several short-lived copies of the app with temporary disks, so RiskByte keeps everything (accounts, alerts,
uploads, audit trail) in a Postgres database when `DATABASE_URL` is set. Locally and in Docker it uses SQLite.

1. In Vercel: **Add New -> Project ->** import this repo. Framework preset: **Other**.
2. Open the project's **Storage** tab, create a **Neon** (Postgres) database and connect it to the project.
   Vercel adds `DATABASE_URL` automatically.
3. Deploy, open the URL and **create an account**. The first account becomes the administrator; later sign-ups are
   analysts who see only their own data. The administrator then activates a subscription on the Subscription page.

Optional settings: `RB_SIGNUP=closed` stops new sign-ups after the first account; `RB_RSA_BITS=2048` speeds up the first start.
Without a database the site explains how to connect one instead of offering sign-up.

Vercel limits uploads to about 4.5 MB per request and has no local LLM, so the optional AI features report that the model is unavailable.

## Roles and permissions

Authorisation lives in one place, `app/perms.py`. Every API endpoint names the permission it needs, and anything not granted is refused (deny by default). The interface reads the same permissions from `/api/session`, but the server is what enforces them.

| Role | Who | Sees and does |
|---|---|---|
| Developer | The RiskByte operator only, by email (`RB_DEVELOPER_EMAILS`). Never stored, never assignable from the Team page. | Everything, including every order with payment references, banks and payers, payment verification and rejection, the full audit trail (payments, licences, failed sign-ins, system entries) and the signed export. Does not take a customer seat. |
| Administrator | First account in a workspace, or promoted by an administrator | Everyone's alerts, events and actions, the team (add, remove, change roles, assign alerts), buying a plan and following its progress, team activity in the audit trail. No payment references, banks, payers or system log entries. |
| Analyst | Default for people who sign up | Logs they upload and alerts assigned to them: upload, triage, notes, propose and decide responses, watchlist. Their own activity in the audit trail. |
| Team member | Assigned by an administrator (the old "Viewer") | Read-only: only alerts assigned to them, with their evidence and actions, plus their own activity. |

`RB_DEVELOPER_EMAILS` (default `kiranrajar00@gmail.com`) lists the developer accounts. These emails are reserved: nobody can sign up with them or add them from the Team page unless `RB_DEVELOPER_SETUP=1` is set while the developer creates the account. Set it only for that sign-up, then remove it.

When an administrator sends payment details, the order goes to **Under review**. The developer opens it on the Subscription page and chooses **Verify payment** (the plan switches on at once) or **Reject** with a reason the administrator sees. `tests/test_roles.py` signs in as each role and probes every resource through the API; set `RB_ACCESS_REPORT=report.json` to save each check.

## Subscriptions

One deployment is one organisation's workspace. Every workspace starts on the **Free** plan, so a company can try RiskByte
straight away, and moves back to Free (keeping its data) if a paid plan ends. Free includes every feature with monthly
limits: 2 users, 5 uploads and 2,000 events per calendar month. Upload previews and the built-in **sample incident** (a
made-up attack anyone can load from the welcome screen) do not count. `RB_FREE_TIER=off` removes the Free plan, so a
workspace is locked until it buys one.

| Plan | Users | Monthly | Yearly (2 months free) |
|---|---|---|---|
| Free | up to 2 | free (5 uploads, 2,000 events a month) | free |
| Starter | up to 5 | PKR 15,000 | PKR 150,000 |
| Professional | up to 20 | PKR 35,000 | PKR 350,000 |
| Enterprise | unlimited | PKR 75,000 | PKR 750,000 |

How an organisation buys access:

1. The administrator signs up, opens **Subscription**, picks a plan and billing period. RiskByte creates an order with a
   reference (for example `RB-9F21C0`) and shows the payment instructions and the workspace ID.
2. They pay and enter the reference from their receipt. The order shows "Payment being checked". Payment methods:
   - Pakistani rupee orders: bank transfer (IBFT) or Raast from any Pakistani bank (they pick which), EasyPaisa, JazzCash,
     NayaPay, SadaPay, and card / Google Pay / Apple Pay through a payment link.
   - Other currencies: international bank transfer (SWIFT), card / Google Pay / Apple Pay, and PayPal if you switch it on
     (PayPal does not accept merchants in Pakistan, so it is off by default).
3. The vendor confirms the payment and issues a licence key for that workspace and order:

        python tools/license.py issue --key vendor-private-key.pem --workspace WS-1A2B3C4D --ref RB-9F21C0 --plan professional --months 12

4. The administrator pastes the key into **Activate a licence key**. The workspace unlocks until the key's end date.

### Online payment with Paddle (cards, PayPal, Apple Pay, Google Pay)

Stripe and PayPal do not accept merchants in Pakistan, so RiskByte uses Paddle as the merchant of record: Paddle takes the
payment, handles sales tax/VAT worldwide and pays out to you. When it is set up, the payment dialog shows **Pay online**,
which opens Paddle's checkout on `/checkout.html`. Paddle then calls `/api/paddle/webhook`, and RiskByte activates the
subscription at once (no licence key needed).

1. Apply for a Paddle seller account (start in the sandbox at sandbox-vendors.paddle.com).
2. Create a product "RiskByte" with six prices: Starter, Professional and Enterprise, each monthly and yearly. Add
   local-currency prices in Paddle if you want customers to pay in PKR, USD, EUR and so on.
3. Create a client-side token, and a notification destination pointing to `https://<your-site>/api/paddle/webhook`
   with the event `transaction.completed`.
4. Set these in Vercel and redeploy:

        PADDLE_ENV=sandbox            # production when you go live
        PADDLE_CLIENT_TOKEN=test_...  # client-side token
        PADDLE_WEBHOOK_SECRET=pdl_ntfset_...
        PADDLE_PRICES={"starter:monthly":"pri_...","starter:yearly":"pri_...","professional:monthly":"pri_...",
                       "professional:yearly":"pri_...","enterprise:monthly":"pri_...","enterprise:yearly":"pri_..."}

Webhooks are accepted only with a valid `Paddle-Signature` (HMAC-SHA256 of `timestamp:body`, at most 30 seconds old), and
only for this workspace's own orders, so one Paddle account can serve many RiskByte deployments. Repeated deliveries are
harmless. Only the checkout page is allowed to load Paddle's script; the rest of the app keeps its strict security policy.

Licence keys are signed with the vendor's Ed25519 private key; RiskByte checks them with the public key in
`app/billing.py` (or `RB_LICENSE_PUBLIC_KEY`). A key cannot be forged, edited, reused or moved to another workspace.
Create your own vendor key pair with `python tools/license.py keygen` and keep the private key out of the repository.
When a subscription ends, every page except Subscription is paused and the data is kept; renewing brings it back.
Plans limit the number of user accounts.

Prices follow the organisation's country. Until the administrator picks a country on the Subscription page, RiskByte uses
the country Vercel reports for their connection (`x-vercel-ip-country`), or Pakistan when running locally.

| Currency | Starter | Professional | Enterprise (per month; yearly = 10 months) |
|---|---|---|---|
| PKR (Pakistan) | 15,000 | 35,000 | 75,000 |
| USD (US and any country not listed) | 59 | 139 | 299 |
| EUR (euro area) | 55 | 129 | 279 |
| GBP (UK) | 47 | 109 | 239 |
| AED (UAE) / SAR (Saudi Arabia) | 219 / 219 | 509 / 519 | 1,099 / 1,119 |
| CAD / AUD / INR | 79 / 89 / 4,900 | 189 / 209 / 11,500 | 399 / 449 / 24,900 |

These are fixed regional prices, not live exchange rates; change them in `PRICES` in `app/billing.py`.

Settings: `RB_PAY_METHODS=bank_transfer,raast,easypaisa,...` chooses which methods are offered; `RB_PAY_DETAILS` is JSON with
what to pay to, by method or group (for example `{"raast": "Riskurity, Meezan Bank, IBAN PK..", "paypal": "pay@example.com"}`);
`RB_PAYMENT_MODE=demo` adds a "Pay now (demo)" button that activates an order instantly (for demonstrations
only); `RB_TRIAL_DAYS=30` gives new workspaces a free trial; `RB_PAY_INSTRUCTIONS` replaces the payment instructions text.

## What the agent does

| Stage | What happens |
|---|---|
| Ingest | JSON / NDJSON, CSV, syslog, Suricata EVE, Zeek JSON, Windows event JSON, nginx/Apache access logs, `.gz` and `.zip`. Unreadable lines are reported, never silently dropped. Timestamps are normalised for the timeline. |
| Detect | Brute force, password spraying, login success after failures, SQL injection, Log4Shell, path traversal, command injection, XSS, scanner user-agents, content discovery (404 floods), port scans, failed sudo, new local accounts, encoded PowerShell, cleared security logs, IDS alerts, Zeek notices, watchlist (IOC) matches. Repeat matches merge into one alert. |
| Triage | Every alert gets a 0–100 risk score with the reasons behind it, a verdict, a plain-language narrative citing evidence IDs (`[E123]`), a MITRE technique and tactic, and a recommended playbook. |
| Respond | For risk 85+ the agent proposes block IP / isolate host / disable account. It never proposes blocking an internal address. A person approves by re-entering their password. |
| Ask | The Agent page answers questions from your data: "what should I do first?", an IP, `alert #12`, `user root`, `T1110`, top attackers, pending approvals. Unmatched questions go to the optional local LLM, otherwise to a log search. |

## Security that is real

Argon2id passwords, password re-confirmation for approvals, HttpOnly SameSite=Strict session cookie (no tokens in JS),
CSRF header, lockout after 5 failures, RBAC (admin / analyst / viewer), strict CSP (no inline scripts or styles), zip path-traversal and size limits,
RSA-4096 signed SHA-256 audit chain with append-only triggers, a verify button and signed export.

## Not built yet (be honest with customers)

Approving an action only **records** the signed decision: there is no firewall / EDR / directory integration yet, and the UI says so.
Also missing: live Wazuh / Suricata / Zeek / TheHive / Splunk connectors, syslog/webhook receivers, credential encryption (no secrets are stored yet),
security scanners (bandit / pip-audit not yet run), independent pentest. The optional AI is a small CPU model: slower and less accurate than large models.
Payments are not taken online yet: there is no card or JazzCash/EasyPaisa merchant gateway, so the vendor confirms each payment by hand before issuing a licence key.
