# Valtry — Self-Hosted Email OTP Verification Backend

[![Node.js](https://img.shields.io/badge/Node.js-%3E%3D22.0.0-339933?logo=node.js&logoColor=white)](https://nodejs.org/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Express](https://img.shields.io/badge/Express-4.21.2-000000?logo=express&logoColor=white)](https://expressjs.com/)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.1-6BA539?logo=openapiinitiative&logoColor=white)](docs/openapi.yaml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](#license)

A lightweight, production-hardened, **outgoing-only email OTP verification backend** built with Node.js, SQLite (WAL mode), an asynchronous encrypted email queue, and a separate background worker. Designed to run comfortably on a **1 GB RAM Ubuntu Server 24.04 LTS** VM—with **no Docker, no Redis, no PostgreSQL, and no paid email delivery providers required**.

---

## Key Features

- **Versioned OTP Lifecycle & Stale-Job Cancellation:** Every OTP request tracks a monotonically increasing `generation` version. Resends and new requests atomically cancel obsolete `queued` / `retry_scheduled` email jobs and wipe their encrypted payloads. Workers perform a pre-SMTP generation validity check and never reactivate an old generation if a resend occurred mid-flight.
- **Worker Ownership, Leases & Safe Recovery:** Each worker uses a unique ID (`hostname-pid-rand`). Jobs are claimed atomically via SQLite `IMMEDIATE` transactions with explicit `locked_by` + `lease_expires_at` leases. Long-running jobs renew leases periodically; recovery only reclaims genuinely expired leases. All updates use conditional ownership checks (`WHERE status = 'processing' AND locked_by = ?`).
- **Activation-Based OTP Expiry:** OTP validity (`otp_expiry_seconds`) starts when SMTP accepts the message rather than being consumed while waiting in the queue. A bounded ceiling (`OTP_MAX_QUEUE_AGE_SECONDS`) ensures un-sent OTPs can never stay valid indefinitely.
- **Encrypted Email Queue Payloads (AES-256-GCM):** Queued HTML and text bodies containing plaintext OTPs are encrypted at rest with versioned AES-256-GCM keys (`QUEUE_ENCRYPTION_KEY`) and AAD bound to `${jobId}:${requestId}:v${generation}`. Payloads are wiped immediately upon completion, supersede, or permanent failure. Key rotation is supported via `QUEUE_ENCRYPTION_KEYS_PREVIOUS`.
- **Hardened Admin Authentication:** Constant-time comparison (`crypto.timingSafeEqual`), persistent SQLite failed-attempt counters, temporary IP lockouts (`429` + `Retry-After`), admin rate limiting, and audit logging of failed, locked, and successful auth attempts (API keys are never logged).
- **Strong Rate Limiting & Quota Controls:** Persistent SQLite limits for global daily quota, per-client daily override, per-IP (minute/hour/day), per-recipient send (hour/day), per-recipient verify (hour), resend cooldown, and suspicious activity audit detection.
- **Structured Logging & Sensitive Redaction:** Correlation IDs (`X-Request-Id`) flow from HTTP requests to `email_jobs` and worker logs. Sensitive keys (`otp`, `code`, `apiKey`, `authorization`, `password`, email bodies) and bearer/`vlt_` tokens are automatically redacted.
- **Smart SMTP Failure Handling:** Classifies errors into `timeout`, `connection`, `auth` (permanent), `temp_reject` (4xx, retryable), `perm_reject` (5xx, permanent), `decryption` (permanent), and `unknown`. Uses exponential backoff with jitter (`±20%`).

---

## Architecture

```mermaid
flowchart TD
    C[Client Application] -->|HTTPS REST + X-API-Key| N[Nginx Reverse Proxy 443 -> 127.0.0.1:3000]
    N --> A[Valtry API - Express + Zod + Helmet]
    A --> DB[(SQLite WAL DB - 0600 perms)]
    A -->|AES-256-GCM encrypted jobs| DB
    W[Valtry Worker - unique ID + leases] -->|Atomic IMMEDIATE claim + lease renewal| DB
    W -->|Verify generation + decrypt in memory| W
    W -->|Loopback SMTP 127.0.0.1:25| P[Postfix outbound-only + OpenDKIM 127.0.0.1:8891]
    P --> R[Recipient Mail Server]
    A -->|Readiness / Metrics / Admin Auth| ADM[Admin Client + X-Admin-Key]
```

### Email Job States & Delivery Semantics

| Status | Meaning |
|--------|---------|
| `queued` | Encrypted payload persisted in SQLite, waiting for a worker. |
| `processing` | Atomically claimed by a worker with `locked_by` and `lease_expires_at`. |
| `accepted_by_local_smtp` | Accepted by the configured SMTP server only. **Does not guarantee inbox delivery.** Encrypted payload wiped. |
| `retry_scheduled` | Transient SMTP failure or expired lease; scheduled for exponential backoff retry with jitter. |
| `failed` | Permanent SMTP/auth/decryption error or exhausted `WORKER_MAX_ATTEMPTS`. Encrypted payload wiped. |
| `superseded` | Cancelled due to newer OTP request, resend, or exceeding `OTP_MAX_QUEUE_AGE_SECONDS`. Encrypted payload wiped. |

### At-Least-Once Delivery Limitation

SQLite transactions and SMTP network operations cannot form a single atomic transaction. If SMTP accepts an email and the worker crashes (or the database fails to commit) *after* SMTP acceptance but *before* marking the job `accepted_by_local_smtp`, the job's lease will eventually expire and another worker may retry sending it. The worker logs a critical `smtp_accepted_db_commit_failed` event with `jobId` and `smtpMessageId` (without OTP or email body). **Exactly-once email delivery cannot be guaranteed over SMTP.**

Additionally, if an OTP is already submitted to SMTP and accepted by the server, a subsequent resend cannot retract the already-accepted message. However, the backend immediately invalidates the old OTP hash and increments `generation`, so only the latest OTP can verify.

---

## OTP Lifecycle & Expiry Trade-offs

1. **Creation / Queueing (`send` / `resend`):**
   - `activated_at = NULL`
   - `max_queue_expires_at = created_at + (otp_expiry_seconds + OTP_MAX_QUEUE_AGE_SECONDS) * 1000`
   - `expires_at` is temporarily set to `max_queue_expires_at`.
2. **Pre-SMTP Check:**
   - Worker verifies `otp_requests.status === 'pending'`, `otp_requests.generation === job.otp_generation`, and `now < max_queue_expires_at`.
   - If the queue was delayed beyond `max_queue_expires_at`, the OTP is marked `expired` and never sent.
3. **Activation (SMTP Acceptance):**
   - Worker atomically sets `activated_at = accepted_at` and narrows `expires_at = min(accepted_at + otp_expiry_seconds * 1000, max_queue_expires_at)` **only if** the OTP is still `pending`, `generation` matches, and `activated_at IS NULL`.
4. **Verification:**
   - When `activated_at IS NOT NULL`, `verify` checks `now < expires_at`.
   - When `activated_at IS NULL`, `verify` checks `now < max_queue_expires_at`.
   - Trade-off: A user whose email waits 4 minutes in a slow queue still receives the full 5-minute verification window after SMTP submission, while the `OTP_MAX_QUEUE_AGE_SECONDS` ceiling prevents indefinite validity if the worker is stopped.

---

## Quick Start (Local Development)

### Prerequisites
- **Node.js `>=22.0.0`**

### 1. Install & configure `.env`
```bash
git clone https://github.com/Sabithulla-16/Email-OTP.git
cd Email-OTP
npm install
cp .env.example .env
```

Generate three strong secrets for `ADMIN_API_KEY`, `OTP_PEPPER`, and `QUEUE_ENCRYPTION_KEY`:
```bash
npm run gen-secret
npm run gen-secret
npm run gen-secret
```

For safe local testing without sending real emails, set `MAIL_TRANSPORT=test`.

### 2. Migrate, test & load simulation
```bash
npm run migrate -- --integrity-check   # Apply migrations and verify DB integrity
npm test                               # Run full unit/integration/security suite (MAIL_TRANSPORT=test)
npm run test:load                      # Simulate 500 OTP requests + 25 burst (no real emails sent)
```

---

## API Overview

Full OpenAPI 3.1 specification: **[docs/openapi.yaml](docs/openapi.yaml)**

### Public / Client Endpoints (`X-API-Key: vlt_live_...`)
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/health` | Minimal liveness check (`{ success: true, status: 'ok' }`) |
| `GET` | `/api/v1/health/ready` | Database readiness check (`200 ready` / `503 not_ready`) |
| `POST` | `/api/v1/otp/send` | Supersede older pending request/jobs & queue encrypted OTP (`202 Accepted`) |
| `POST` | `/api/v1/otp/verify` | Atomically verify and consume an OTP |
| `POST` | `/api/v1/otp/resend` | Increment generation, cancel older queued jobs & enqueue new OTP |

### Admin Endpoints (`X-Admin-Key: <admin-key>`)
| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/api/v1/admin/config` | View effective configuration (no secrets returned) |
| `PATCH` | `/api/v1/admin/config` | Update sender, templates, OTP & quota settings (audited) |
| `POST` | `/api/v1/admin/clients` | Create API client (plaintext key returned once) |
| `GET` | `/api/v1/admin/clients` | List API clients (prefixes & metadata only) |
| `POST` | `/api/v1/admin/clients/:id/rotate-key` | Rotate client API key immediately |
| `GET` | `/api/v1/admin/usage` | Daily usage counters & queue summary |
| `GET` | `/api/v1/admin/metrics` | Operational metrics: OTP stats, queue depth, SMTP success/failure rates, avg wait/processing time, worker heartbeats, DB health |
| `GET` | `/api/v1/admin/email-jobs` | List email jobs (supports `?status=failed&limit=50`) |
| `GET` | `/api/v1/admin/email-jobs/:id` | Inspect email job status, generation, failure category & timing |

---

## Key Environment Variables

See `.env.example` for the complete documented list. Important security & reliability settings:

| Variable | Default | Notes |
|----------|---------|-------|
| `ADMIN_API_KEY_FILE` / `ADMIN_API_KEY` | required | Min 24 chars. Prefer `*_FILE` outside app dir (`chmod 640`). |
| `OTP_PEPPER_FILE` / `OTP_PEPPER` | required | Min 24 chars. Used for HMAC-SHA256 OTP & identifier hashing. |
| `QUEUE_ENCRYPTION_KEY_FILE` / `QUEUE_ENCRYPTION_KEY` | required in prod | Min 24 chars (or 64 hex chars). AES-256-GCM key for email queue payloads. |
| `QUEUE_ENCRYPTION_KEY_VERSION` | `1` | Active key version for new jobs. |
| `QUEUE_ENCRYPTION_KEYS_PREVIOUS` | empty | JSON map for key rotation, e.g. `{"1":"old_secret..."}`. |
| `WORKER_LOCK_TIMEOUT_MS` | `60000` | Automatically clamped to at least `2 * SMTP_TIMEOUT_MS`. |
| `WORKER_LEASE_RENEW_INTERVAL_MS` | `lock/3` | Lease renewal interval during long SMTP calls. |
| `WORKER_RETRY_BASE_DELAY_MS` / `MAX_DELAY_MS` | `15000` / `1800000` | Exponential backoff bounds with `±20%` jitter. |
| `OTP_MAX_QUEUE_AGE_SECONDS` | `900` | Maximum extra time an un-sent OTP may remain eligible in queue. |
| `ADMIN_MAX_FAILED_ATTEMPTS` | `5` | Failures within window before temporary IP lockout. |
| `ADMIN_FAILURE_WINDOW_SECONDS` | `900` | Sliding failure window. |
| `ADMIN_LOCKOUT_SECONDS` | `900` | Temporary lockout duration. |
| `ADMIN_RATE_LIMIT_PER_MINUTE` | `60` | Per-IP admin endpoint request limit. |
| `RATE_LIMIT_IP_PER_MINUTE` / `HOUR` / `DAY` | `10` / `60` / `300` | Per-IP send limits. |
| `RATE_LIMIT_EMAIL_PER_HOUR` / `DAY` | `5` / `10` | Per-recipient send limits. |
| `RATE_LIMIT_VERIFY_EMAIL_PER_HOUR` | `20` | Per-recipient verification attempt limit. |

---

## Database Migrations & Key Rotation

- **Migrations:** Versioned SQL files live in `src/db/migrations/` (`001_init.sql`, `002_production_readiness.sql`). Migration `002` preserves existing rows and legacy unencrypted queued jobs safely (turning `foreign_keys = OFF` during table rebuild and running `PRAGMA foreign_key_check` before commit).
- **File permissions:** SQLite DB, `-wal`, and `-shm` files are chmod'd `0600` on POSIX systems. Keep `/var/lib/valtry` owned by `valtry:valtry` with mode `0750`.
- **Queue Encryption Key Rotation:**
  1. Keep old key in `QUEUE_ENCRYPTION_KEYS_PREVIOUS='{"1":"<old-key>"}'`.
  2. Put new key in `QUEUE_ENCRYPTION_KEY_FILE` and bump `QUEUE_ENCRYPTION_KEY_VERSION=2`.
  3. Restart API and worker. New jobs encrypt with `v2`; existing `v1` jobs decrypt seamlessly until drained.
  4. Once no `v1` jobs remain (`queued`/`retry_scheduled`/`processing`), remove `v1` from `QUEUE_ENCRYPTION_KEYS_PREVIOUS`.

---

## Deployment, DNS & Rollback

### Required DNS Records
See **[docs/DNS_AND_NETWORK_GUIDE.md](docs/DNS_AND_NETWORK_GUIDE.md)** for full instructions:
- **A/AAAA:** `api.yourdomain.com` and `mail.yourdomain.com` pointing to your server's public IP.
- **PTR / rDNS:** Provider reverse DNS for your server IP → `mail.yourdomain.com`.
- **SPF:** `TXT yourdomain.com` allowing the sending IP.
- **DKIM:** `TXT <selector>._domainkey.yourdomain.com` generated by `scripts/generate-dkim.sh`.
- **DMARC:** `TXT _dmarc.yourdomain.com`.

### Operations
```bash
# Read-only preflight check (DNS, ports, outbound TCP 25)
bash scripts/preflight-check.sh yourdomain.com

# Install (idempotent, generates secrets including queue_encryption_key, validates Postfix/OpenDKIM/systemd)
sudo bash scripts/install.sh

# Backup (WAL-safe, gzipped, chmod 600)
sudo bash scripts/backup.sh

# Update (backs up DB, preserves /etc/valtry and /var/lib/valtry, runs migrate --integrity-check, checks /health/ready)
sudo bash scripts/update.sh /path/to/updated/repo

# Manual retention cleanup + integrity check
npm run cleanup -- --integrity-check
```

### Rollback
If an update fails after `scripts/update.sh`:
1. Restore the previous `src/` directory copied to `/tmp/valtry-src-prev-<timestamp>` (printed by `update.sh`).
2. Restore the pre-update DB backup via `sudo bash scripts/restore.sh /var/backups/valtry/valtry-<timestamp>.db.gz`.
3. Restart services: `sudo systemctl restart valtry-api.service valtry-worker.service`.

---

## Verified Local Test Results (`MAIL_TRANSPORT=test`)

- **Automated test suite (`npm test`):** `31 / 31` passing (~910 ms) across 5 suites:
  - Core OTP API & auth separation (`13` tests)
  - OTP resend, stale job cancellation, mid-flight resend, delayed activation & max queue age (`6` tests)
  - Worker leases, renewal, ownership enforcement, concurrent workers, SMTP classification & exponential backoff with jitter (`5` tests)
  - AES-256-GCM encryption, key rotation, admin brute-force lockout, log redaction, readiness & metrics endpoints (`4` tests)
  - Legacy `001 -> 002` DB migration, integrity check, retention cleanup preserving active lockouts, and env validation (`3` tests)
- **Load simulation (`npm run test:load`, 500 OTP requests, 0 real emails):**
  - `500 / 500` accepted (`202`), `0` errors
  - 25-request burst: `95.82 ms` (`p50: 89.45 ms`, `p99: 90.96 ms`)
  - 475 sequential: `927.15 ms` (`p50: 1.77 ms`, `p99: 6.23 ms`)
  - Queue drain (`500` encrypted jobs): `190.16 ms`
  - Memory: `45.63 MB` heap used / `137.27 MB` RSS

---

## Known Limitations

- **SMTP at-least-once delivery:** A crash or DB commit error after SMTP acceptance can cause a duplicate email upon lease recovery.
- **Port 25 restrictions:** Many cloud providers block outbound TCP port 25 by default; verify with `scripts/preflight-check.sh`.
- **Inbox placement not guaranteed:** SMTP acceptance does not guarantee inbox delivery; sender reputation, SPF/DKIM/DMARC, and PTR alignment are required.
- **Single-node SQLite:** Suitable for transactional workloads (~500–2000 emails/day), not multi-node horizontal clustering.
- **Dependency advisories (`npm audit --omit=dev`):** `express@4.21.2` (`body-parser`, `path-to-regexp`, `qs`), `nodemailer@6.10.0`, and `zod@3.24.2` have upstream advisories requiring major/breaking upgrades (`express@4.22.3`, `nodemailer@10.x`, `zod@4.x`). Review and upgrade intentionally with full regression testing.

---

## License

MIT
