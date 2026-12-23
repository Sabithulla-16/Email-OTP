# Valtry Python Security Model

## Cryptographic Design
- **OTP Generation:** Uses Python's `secrets.choice` backed by the OS CSPRNG.
- **OTP Storage:** Plaintext OTPs are never written to SQL. Each OTP is hashed with HMAC-SHA256 bound to `(project_id, otp_id, generation, normalized_code)`.
- **Identifier Pseudonymization:** Email addresses and IP addresses are HMAC-SHA256 hashed before being stored in `valtry_otp_records` and `valtry_rate_limit_events`.
- **Constant-Time Verification:** Uses `hmac.compare_digest` to prevent timing attacks.

## Race Conditions & Replay Protection
- Verification and consumption occur inside a single database transaction with dialect-appropriate locking (`BEGIN IMMEDIATE` for SQLite, `FOR UPDATE` for PostgreSQL/MySQL/MariaDB, `UPDLOCK, ROWLOCK` for MSSQL).
- Conditional update (`WHERE id = :id AND status = 'pending'`) verifies single-row consumption.
- Custom SQL adapters declaring `capabilities.atomic_verify = False` are rejected by default (`require_atomic_storage=True`).

## Logging & Secret Handling
- `RedactingLogger` strips sensitive keys (`otp`, `code`, `password`, `api_key`, `secret`, `database_url`, email bodies) and `Bearer` / `vlt_` tokens.
- `EmailMessage.__repr__`, `SMTPConfig.__repr__`, API email providers, and `HostedValtryClient.__repr__` redact bodies and credentials.
- `redact_database_url()` masks passwords in SQL connection URLs.
- A persistent `secret_key` (≥16 characters; ≥32 random bytes recommended) is **mandatory** for self-hosted `Valtry` and `AsyncValtry`. Missing or empty `secret_key` raises `ConfigurationError` — Valtry never generates an ephemeral fallback key.

## Email Enumeration Protection
- Set `ValtryConfig(enumeration_safe_errors=True)` to return generic `"Invalid or expired verification code."` messages for all OTP verification failures.

## Delivery Failure Safety
- If email delivery fails via `EmailProvider`, the newly persisted OTP record is immediately invalidated (`superseded`) so no undelivered OTP remains active.
