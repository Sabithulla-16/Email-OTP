# Changelog

All notable changes to the Valtry Python SDK will be documented in this file.

## [0.1.0] - 2026-12-23

### Added
- Independent Python SDK package (`valtry-python/`) preserving the existing Node.js implementation.
- Core OTP engine with cryptographically secure generation (`secrets`), generation-bound HMAC-SHA256 hashing, atomic verification, expiration, resend cooldown, max attempts, and injectable clock/logger.
- Provider-independent `EmailProvider` / `AsyncEmailProvider` interfaces with Generic SMTP implementation and optional API adapters (Amazon SES, SendGrid, Mailgun, Resend, Postmark, Azure Communication Services Email).
- Multi-language HTML and plain-text email template renderer (`en`, `es`, `fr`, `de`).
- SQL-only storage architecture (`OTPStore`, `RateLimitStore`, `AuditStore`, `ProjectStore`) with zero-dependency SQLite (`BEGIN IMMEDIATE` + WAL) and SQLAlchemy-backed PostgreSQL, MySQL, MariaDB, and Microsoft SQL Server adapters.
- Persistent SQL-based rate limiting for email, IP, project, verification attempts, and resends.
- Queue abstraction (`QueueProvider` / `AsyncQueueProvider`) with direct delivery and SQL-backed job queue.
- Sync and Async `Valtry` clients plus `Valtry.hosted()` client architecture.
- Optional FastAPI, Django, and Flask integrations.
- Automated test suite, examples, and documentation.
