"""Quick start example: SQLite + Generic SMTP."""

import os

from valtry import EmailConfig, OTPPolicy, Valtry, ValtryConfig
from valtry.providers.email import SMTPConfig, SMTPProvider
from valtry.providers.storage import SQLiteStore

def main() -> None:
    store = SQLiteStore("sqlite:///valtry_example.db")
    email_provider = SMTPProvider(
        SMTPConfig(
            host=os.environ.get("SMTP_HOST", "smtp.example.com"),
            port=int(os.environ.get("SMTP_PORT", "587")),
            username=os.environ.get("SMTP_USER"),
            password=os.environ.get("SMTP_PASS"),
            use_tls=True,
            from_email=os.environ.get("FROM_EMAIL", "no-reply@example.com"),
            from_name="MyApp",
        )
    )
    config = ValtryConfig(
        project_id="my-app",
        secret_key=os.environ["VALTRY_SECRET_KEY"],
        otp_policy=OTPPolicy(length=6, ttl_seconds=300, max_attempts=5, resend_cooldown_seconds=60),
        email_config=EmailConfig(from_email="no-reply@example.com", from_name="MyApp", app_name="MyApp"),
    )

    with Valtry(email_provider=email_provider, otp_store=store, config=config) as client:
        sent = client.send_otp("user@example.com", purpose="login")
        print(f"Sent OTP id={sent.otp_id} expires={sent.expires_at.isoformat()}")

        code = input("Enter OTP code: ").strip()
        result = client.verify_otp("user@example.com", code, purpose="login")
        print(f"Verified: {result.verified}")


if __name__ == "__main__":
    main()
