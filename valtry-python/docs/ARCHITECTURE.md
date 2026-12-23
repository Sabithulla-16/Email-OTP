# Valtry Python Architecture

## Design Principles

1. **Provider Independence:** `OTPManager` and `AsyncOTPManager` depend only on abstract interfaces (`OTPStore`, `RateLimitStore`, `AuditStore`, `EmailProvider`, `QueueProvider`, `Clock`, `Logger`).
2. **SQL-Only Storage:** All persistent state is stored in relational SQL databases. No Redis, MongoDB, DynamoDB, or other NoSQL stores are required or supported.
3. **Lightweight Core:** `pip install valtry` has zero mandatory third-party runtime dependencies. SQLite and Generic SMTP work out of the box using Python's standard library.
4. **Atomic Verification:** Two concurrent verification requests can never both consume the same OTP. Each SQL dialect uses its native locking mechanism:
   - **SQLite:** `BEGIN IMMEDIATE` write-lock transactions + WAL mode + `threading.RLock`.
   - **PostgreSQL:** Transactional `SELECT ... FOR UPDATE`.
   - **MySQL / MariaDB:** InnoDB transactional `SELECT ... FOR UPDATE`.
   - **Microsoft SQL Server:** Transactional `WITH (UPDLOCK, ROWLOCK)`.

## Module Layout

- `valtry.client`: `Valtry` (sync) and `AsyncValtry` (async) high-level clients + `.hosted()` factory.
- `valtry.config`: Validated immutable config dataclasses (`OTPPolicy`, `RateLimitPolicy`, `RetryPolicy`, `PoolConfig`, `EmailConfig`, `ValtryConfig`).
- `valtry.core`: `OTPGenerator`, `OTPVerifier`, `OTPManager`, `AsyncOTPManager`, `Clock`, `Logger`, `security`.
- `valtry.providers.email`: `EmailProvider`, `AsyncEmailProvider`, `SMTPProvider`, and optional API providers (`ses`, `sendgrid`, `mailgun`, `resend`, `postmark`, `azure`).
- `valtry.providers.storage`: `OTPStore`, `RateLimitStore`, `AuditStore`, `ProjectStore` + `SQLiteStore`, `PostgreSQLStore`, `MySQLStore`, `MariaDBStore`, `MSSQLStore`.
- `valtry.providers.queue`: `QueueProvider`, `DirectDeliveryQueue`, `AsyncDirectDeliveryQueue`, `InMemoryBackgroundQueue`.
- `valtry.integrations`: Optional FastAPI, Django, and Flask helpers.
- `valtry.hosted`: `HostedValtryClient` and `AsyncHostedValtryClient`.
- `valtry.templates`: Multi-language HTML and plain-text template renderer.
