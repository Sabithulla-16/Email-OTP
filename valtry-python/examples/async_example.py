"""Async example using AsyncValtry + AsyncSQLiteStore + AsyncSMTPProvider."""

import asyncio
import os

from valtry import AsyncValtry, ValtryConfig
from valtry.providers.email import AsyncSMTPProvider, SMTPConfig
from valtry.providers.storage import AsyncSQLiteStore


async def main() -> None:
    store = AsyncSQLiteStore("sqlite:///valtry_async.db")
    email_provider = AsyncSMTPProvider(
        SMTPConfig(
            host=os.environ.get("SMTP_HOST", "smtp.example.com"),
            port=587,
            username=os.environ.get("SMTP_USER"),
            password=os.environ.get("SMTP_PASS"),
            use_tls=True,
            from_email="no-reply@example.com",
        )
    )
    config = ValtryConfig(
        project_id="async-app",
        secret_key=os.environ.get("VALTRY_SECRET_KEY", "change-me-to-a-long-random-secret"),
    )
    async with AsyncValtry(email_provider=email_provider, otp_store=store, config=config) as client:
        res = await client.send_otp("user@example.com", purpose="email_verification")
        print("OTP sent:", res.otp_id)


if __name__ == "__main__":
    asyncio.run(main())
