# Valtry Python SDK

**Valtry** is a provider-independent, **SQL-only** Python OTP framework with both synchronous and asynchronous APIs, pluggable email providers, persistent SQL rate limiting, and security-first defaults.

> **Repository Note:** This package lives in `valtry-python/` alongside the original Node.js backend at the repository root. The Node.js implementation is preserved untouched and Valtry Python has no dependency on Node.js.

## Features

- **Core OTP Engine:** Cryptographically secure generation (`secrets`), numeric / alphanumeric / custom charsets, configurable TTL / max lifetime / max attempts / resend cooldown / max resends, multiple verification purposes, injectable `Clock` and `Logger`.
- **SQL-Only Storage:** Standardized `OTPStore`, `RateLimitStore`, `AuditStore`, and `ProjectStore` interfaces. Zero Redis or NoSQL dependencies.
  - **SQLite** (built-in, zero external dependencies, WAL mode + `BEGIN IMMEDIATE`)
  - **PostgreSQL** *(experimental — not live-tested)* (`SELECT ... FOR UPDATE`, optional extra `[postgres]` / `[postgres-async]`)
  - **MySQL** *(experimental — not live-tested)* (InnoDB `SELECT ... FOR UPDATE`, optional extra `[mysql]` / `[mysql-async]`)
  - **MariaDB** *(experimental — not live-tested)* (optional extra `[mariadb]`)
  - **Microsoft SQL Server** *(experimental — not live-tested)* (`WITH (UPDLOCK, ROWLOCK)`, optional extra `[mssql]`)
- **Email Providers:** Generic SMTP (zero dependencies, TLS/SSL, auth, timeouts) plus optional **experimental** (not live-tested) API adapters for **Amazon SES**, **SendGrid**, **Mailgun**, **Resend**, **Postmark**, and **Azure Communication Services Email**.
- **Templates:** Localized HTML & plain-text templates (`en`, `es`, `fr`, `de`) with HTML escaping and branding.
- **Framework Integrations (Optional):** Django (unit-tested with mock settings), plus **experimental** (not live-tested) FastAPI and Flask integrations.
- **Dual Mode:** Self-hosted (`Valtry(...)`) or Valtry Cloud API (`Valtry.hosted(api_key=...)`).

## Installation

```bash
# Core package (SQLite + Generic SMTP + sync/async + hosted sync client)
pip install valtry

# SQL database extras
pip install "valtry[postgres]"
pip install "valtry[postgres-async]"
pip install "valtry[mysql]"
pip install "valtry[mysql-async]"
pip install "valtry[mariadb]"
pip install "valtry[mssql]"

# Email provider extras
pip install "valtry[ses]"
pip install "valtry[sendgrid]"
pip install "valtry[mailgun]"
pip install "valtry[resend]"
pip install "valtry[postmark]"
pip install "valtry[azure-email]"

# Framework extras
pip install "valtry[fastapi]"
pip install "valtry[django]"
pip install "valtry[flask]"
```

## Quick Start (SQLite + SMTP)

```python
from valtry import EmailConfig, OTPPolicy, Valtry, ValtryConfig
from valtry.providers.email import SMTPConfig, SMTPProvider
from valtry.providers.storage import SQLiteStore

store = SQLiteStore("sqlite:///valtry.db")
email_provider = SMTPProvider(
    SMTPConfig(
        host="smtp.example.com",
        port=587,
        username="user",
        password="password",
        use_tls=True,
        from_email="no-reply@example.com",
        from_name="MyApp",
    )
)

config = ValtryConfig(
    project_id="my-app",
    secret_key="replace-with-a-strong-random-secret-key",
    otp_policy=OTPPolicy(length=6, ttl_seconds=300, max_attempts=5, resend_cooldown_seconds=60),
    email_config=EmailConfig(from_email="no-reply@example.com", from_name="MyApp", app_name="MyApp"),
)

with Valtry(email_provider=email_provider, otp_store=store, config=config) as client:
    sent = client.send_otp("user@example.com", purpose="login", ip_address="203.0.113.10")
    verified = client.verify_otp("user@example.com", "123456", purpose="login")
```

## Cloud SQL Connection Examples

Valtry works with any SQL database reachable via SQLAlchemy URL:

```python
from valtry.providers.storage import PostgreSQLStore, MySQLStore

# AWS RDS / Supabase / Neon / Railway / Render / Google Cloud SQL (PostgreSQL)
pg_store = PostgreSQLStore("postgresql://user:password@host:5432/valtry")

# AWS RDS / Azure Database / Cloud SQL (MySQL)
mysql_store = MySQLStore("mysql+pymysql://user:password@host:3306/valtry")
```

## Custom Email Provider

```python
from valtry import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email import EmailProvider

class MyEmailProvider(EmailProvider):
    name = "my_provider"

    def send(self, message: EmailMessage) -> DeliveryResult:
        # Send via your internal API or SDK
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)
```

## Custom SQL Adapter

Subclass `OTPStore` (and optionally `RateLimitStore`, `AuditStore`, `ProjectStore`) from `valtry.providers.storage.base`.
Your adapter MUST declare `capabilities` accurately. If `capabilities.atomic_verify` is `False`, Valtry refuses to run when `ValtryConfig(require_atomic_storage=True)` (the default).

## Async Usage

```python
from valtry import AsyncValtry, ValtryConfig
from valtry.providers.email import AsyncSMTPProvider, SMTPConfig
from valtry.providers.storage import AsyncSQLiteStore

config = ValtryConfig(
    project_id="my-async-app",
    secret_key="replace-with-a-strong-random-secret-key",
)

async with AsyncValtry(
    email_provider=AsyncSMTPProvider(
        SMTPConfig(host="smtp.example.com", from_email="no-reply@example.com")
    ),
    otp_store=AsyncSQLiteStore("sqlite:///valtry.db"),
    config=config,
) as client:
    await client.send_otp("user@example.com", purpose="registration")
```

## Hosted Mode (Mode B)

```python
from valtry import Valtry

client = Valtry.hosted(api_key="vlt_live_your_api_key")
client.send_otp("user@example.com", purpose="login")
usage = client.get_usage()
```

## Framework Integrations

- **FastAPI** *(experimental — not live-tested)*: `from valtry.integrations.fastapi import create_otp_router`
- **Django**: `from valtry.integrations.django import DjangoValtryService`
- **Flask** *(experimental — not live-tested)*: `from valtry.integrations.flask import create_otp_blueprint`

## Running Tests

```bash
cd valtry-python
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [PyPI Publishing](docs/PYPI_PUBLISHING.md)
- [Implementation Report](docs/IMPLEMENTATION_REPORT.md)

## License

MIT
