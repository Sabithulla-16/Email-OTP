# Valtry — Self-Hosted Email OTP Verification Backend

[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D22.0.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Express](https://img.shields.io/badge/Express-4.21.2-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.1-6BA539?logo=openapiinitiative&logoColor=white)](docs/openapi.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](#license)

A lightweight, production-minded, **outgoing-only email OTP verification backend** designed to run comfortably on a **1 GB RAM Ubuntu Server 24.04 LTS** VM (such as Oracle Cloud Always Free `VM.Standard.E2.1.Micro`)—with **no Docker, no Kubernetes, and no paid email delivery providers required**.

---

## Key Features

- **Non-blocking Email Queue:** API requests return `202 Accepted` immediately after persisting jobs in SQLite. A dedicated background worker handles SMTP delivery with exponential backoff retries and stale-lock recovery.
- **Strong OTP Security:** CSPRNG generation (`crypto.randomInt`), HMAC-SHA256 keyed hashing bound to `requestId` + external `OTP_PEPPER`, constant-time comparisons (`crypto.timingSafeEqual`), and atomic SQLite `IMMEDIATE` transactions to prevent concurrent reuse.
- **No Dashboard Needed:** Manage sender name/email, HTML & plain-text templates, OTP length, expiry, resend cooldown, max attempts, daily quota, per-recipient limits, allowed purposes, and API client keys via authenticated Admin REST APIs.
- **Strict Auth Separation:** Client API keys (`vlt_live_...`) are hashed before storage and shown once on creation/rotation. Client keys cannot access admin routes, and the admin key cannot send OTPs as a client.
- **1 GB RAM Tuned:** Minimal pinned dependencies, SQLite WAL mode with bounded cache, loopback-only Postfix & OpenDKIM configs, hardened systemd services with `MemoryMax` guardrails, and Nginx reverse proxy with TLS.
- **Interactive Local Testing & Simulation:** Includes `npm run send-test` (interactive real-email send & verify tester), `npm run smoke` (local smoke test), `npm test` (automated `node:test` suite), and `npm run test:load` (500-email simulation in test mode).

---

## Architecture

```text
Client Application
        │
        │ HTTPS (REST API)
        ▼
Nginx Reverse Proxy (443 → 127.0.0.1:3000)
        │
        ▼
Valtry Node.js API (Express + Zod + Helmet)
        ├── SQLite Database (WAL mode, foreign keys)
        ├── OTP Engine (CSPRNG + HMAC-SHA256 + pepper)
        ├── Rate Limiting & Daily Quota (persistent SQLite)
        └── Persistent Email Job Queue
        │
        ▼
Valtry Worker (systemd service)
        │
        │ Loopback SMTP (127.0.0.1:25)
        ▼
Postfix (outbound-only) + OpenDKIM (127.0.0.1:8891)
        │
        ▼
Recipient Mail Server
```

### Email Job States & Delivery Semantics

| Status | Meaning |
|--------|---------|
| `queued` | Persisted in SQLite, waiting for the worker. |
| `processing` | Claimed by a worker instance. |
| `accepted_by_local_smtp` | Accepted by the configured SMTP server only. **Does not guarantee inbox delivery**—recipient servers may still defer, spam-folder, or bounce the message. |
| `retry_scheduled` | Transient SMTP failure; scheduled for exponential backoff retry. |
| `failed` | Exhausted `WORKER_MAX_ATTEMPTS`. |

---

## Quick Start (Local Development)

### Prerequisites
- **Node.js `>=22.0.0`** (uses native `--env-file-if-exists=.env` and `node:test`)

### 1. Install dependencies & configure `.env`
```bash
git clone https://github.com/Sabithulla-16/Email-OTP.git
cd Email-OTP
npm install
cp .env.example .env
```

Generate two strong secrets and paste them into `.env` (`ADMIN_API_KEY` and `OTP_PEPPER`):
```bash
npm run gen-secret
npm run gen-secret
```

For safe local testing without sending real emails, set `MAIL_TRANSPORT=test` in `.env`.

### 2. Run migrations, tests & load simulation
```bash
npm run migrate     # Initialize SQLite schema
npm test            # Run full automated test suite (MAIL_TRANSPORT=test)
npm run test:load   # Simulate 500 OTP requests + 25 burst (no real emails sent)
```

### 3. Run the API & test end-to-end
```bash
# Terminal 1
npm start

# Terminal 2 (quick automated smoke test)
npm run smoke
npm run worker:once

# Or interactive OTP tester (prompts for To email, length, expiry, and verifies code)
npm run send-test
```

---

## API Overview

Full OpenAPI 3.1 specification: **[docs/openapi.yaml](docs/openapi.yaml)**
Ready-to-run examples: **[examples/client-curl.sh](examples/client-curl.sh)** and **[examples/client-node.js](examples/client-node.js)**

### Public / Client Endpoints (`X-API-Key: vlt_live_...`)
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Minimal health check (no secrets or infra details) |
| `POST` | `/api/v1/otp/send` | Queue a new OTP email (`202 Accepted`) |
| `POST` | `/api/v1/otp/verify` | Atomically verify and consume an OTP |
| `POST` | `/api/v1/otp/resend` | Regenerate & queue OTP (subject to cooldown) |

### Admin Endpoints (`X-Admin-Key: <admin-key>`)
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/admin/config` | View effective configuration (no secrets returned) |
| `PATCH` | `/api/v1/admin/config` | Update sender, templates, OTP & quota settings (live reload, audited) |
| `POST` | `/api/v1/admin/clients` | Create API client (plaintext key returned once) |
| `GET` | `/api/v1/admin/clients` | List API clients (prefixes & metadata only) |
| `POST` | `/api/v1/admin/clients/:id/rotate-key` | Rotate client API key (invalidates old key immediately) |
| `GET` | `/api/v1/admin/usage` | Daily usage counters & queue summary |
| `GET` | `/api/v1/admin/email-jobs/:id` | Inspect email job status & SMTP response metadata |

---

## Production Deployment (Ubuntu 24.04 / Oracle Cloud Always Free)

1. **Preflight check (read-only)** — inspect RAM, disk, IP, DNS, and **outbound TCP port 25**:
   ```bash
   bash scripts/preflight-check.sh valtry.dev
   ```
   > If Oracle Cloud blocks outbound port 25 on your tenancy, request removal through the official OCI support process. Do not attempt to bypass provider restrictions.

2. **Install stack & services** (Node.js 22, Postfix, OpenDKIM, Nginx, Certbot, UFW, swapfile, non-root `valtry` user, systemd units):
   ```bash
   sudo bash scripts/install.sh
   ```

3. **Generate OpenDKIM keys & publish DNS records:**
   ```bash
   sudo bash scripts/generate-dkim.sh valtry.dev valtry
   ```
   See **[docs/DNS_AND_NETWORK_GUIDE.md](docs/DNS_AND_NETWORK_GUIDE.md)** for exact DNS records, Cloudflare DNS-only notes, OCI Security List rules, and PTR/rDNS setup.

4. **Verify DNS propagation:**
   ```bash
   bash scripts/verify-dns.sh valtry.dev valtry
   ```

5. **Enable Nginx reverse proxy & Let's Encrypt HTTPS:**
   ```bash
   sudo cp deploy/nginx/api.valtry.dev.conf /etc/nginx/sites-available/api.valtry.dev
   sudo ln -s /etc/nginx/sites-available/api.valtry.dev /etc/nginx/sites-enabled/
   sudo nginx -t && sudo systemctl reload nginx
   sudo certbot --nginx -d api.valtry.dev
   ```

6. **Enable UFW firewall (review SSH rule first):**
   ```bash
   sudo bash deploy/ufw/firewall-setup.sh
   ```

---

## Configuration Precedence

1. **Environment-only (require restart):** `HOST`, `PORT`, `DATABASE_PATH`, `ADMIN_API_KEY_FILE`, `OTP_PEPPER_FILE`, `MAIL_TRANSPORT`, `SMTP_*`, `WORKER_*`, `RATE_LIMIT_IP_*`, `RETENTION_*`.
2. **Database-managed (live reload via Admin API, audited):** `senderName`, `senderEmail`, `emailSubject`, `emailHtmlTemplate`, `emailTextTemplate`, `otpLength`, `otpExpirySeconds`, `resendCooldownSeconds`, `maxVerifyAttempts`, `dailyQuota`, `perRecipientHourlyLimit`, `perRecipientDailyLimit`, `allowedPurposes`.

---

## Operations: Backup, Restore & Update

```bash
# Consistent online SQLite backup (WAL-safe, gzipped, chmod 600)
sudo bash scripts/backup.sh

# Safe restore with integrity check & pre-restore copy
sudo bash scripts/restore.sh /var/backups/valtry/valtry-<timestamp>.db.gz

# Safe update (backup, npm ci, migrate, restart, health check)
sudo bash scripts/update.sh /path/to/updated/repo

# Inspect logs (OTP codes are never logged)
sudo journalctl -u valtry-api -u valtry-worker -f
```

---

## Verified Local Test Results (`MAIL_TRANSPORT=test`)

- **Automated test suite (`npm test`):** `13 / 13` passing (~390 ms) covering auth separation, hashed storage, expiration, max attempts, resend cooldown, rate limits, daily quota, config validation, HTML escaping, audit logging, key rotation, retry backoff/failure, concurrent reuse prevention, and retention cleanup.
- **Load simulation (`npm run test:load`, 500 OTP requests, 0 real emails):**
  - `500 / 500` accepted (`202`), `0` errors
  - 25-request burst: `95.4 ms` (`p50: 86.13 ms`, `p99: 88.48 ms`)
  - 475 sequential: `861.92 ms` (`p50: 1.6 ms`, `p99: 5.23 ms`)
  - Queue drain (`500` jobs): `48.75 ms`
  - Memory: `43.15 MB` heap used / `119.32 MB` RSS

---

## Known Limitations & Deliverability Notes

- **Port 25 restrictions:** Outbound TCP port 25 is blocked by default on many cloud providers (including Oracle Cloud Free Tier). Always test first with `scripts/preflight-check.sh`.
- **No guaranteed 500/day inbox placement:** Self-hosted IPs start with no sender reputation. Verify PTR, SPF, DKIM, and DMARC alignment and warm up sending gradually.
- **Outbound only:** Using `otp@valtry.dev` as the `From` address does not create an inbox.
- **Single-node SQLite:** Well-suited for ~500 emails/day transactional workloads; not designed for horizontal multi-node clustering.

---

## License

MIT
