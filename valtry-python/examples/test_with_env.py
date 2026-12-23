"""Local end-to-end test runner for Valtry Python SDK using the root .env file.

Usage:
    # 1. Safe dry-run (no real email sent):
    PYTHONPATH=src python examples/test_with_env.py --dry-run

    # 2. Send a real OTP email and verify it interactively:
    PYTHONPATH=src python examples/test_with_env.py --to you@example.com
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from valtry import (
    DeliveryResult,
    DeliveryStatus,
    EmailConfig,
    EmailMessage,
    OTPPolicy,
    Valtry,
    ValtryConfig,
)
from valtry.core.logger import RedactingLogger
from valtry.exceptions import OTPError
from valtry.providers.email import EmailProvider, SMTPConfig, SMTPProvider
from valtry.providers.storage import SQLiteStore


def load_dotenv_file(env_path: Path) -> None:
    """Minimal stdlib .env loader (does not overwrite existing environment variables)."""
    if not env_path.exists():
        raise FileNotFoundError(f".env file not found at: {env_path}")
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        os.environ.setdefault(key, value)


class DryRunMailer(EmailProvider):
    name = "dry_run"

    def __init__(self) -> None:
        self.last_message: EmailMessage | None = None

    def send(self, message: EmailMessage) -> DeliveryResult:
        self.last_message = message
        print(f"[DRY RUN] Would send email to {message.to_email} | Subject: {message.subject}")
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id="dry-run-1",
        )


def build_smtp_provider() -> SMTPProvider:
    host = os.environ["SMTP_HOST"]
    port = int(os.environ.get("SMTP_PORT", "587"))
    secure = os.environ.get("SMTP_SECURE", "").lower() in {"1", "true", "yes"} or port == 465
    ignore_tls = os.environ.get("SMTP_IGNORE_TLS", "").lower() in {"1", "true", "yes"}
    timeout_ms = int(os.environ.get("SMTP_TIMEOUT_MS", "15000"))
    timeout_s = max(1.0, timeout_ms / 1000.0)
    smtp_user = os.environ.get("SMTP_USER")
    smtp_pass = os.environ.get("SMTP_PASS")
    from_email = os.environ.get("FROM_EMAIL") or smtp_user or "no-reply@example.com"

    cfg = SMTPConfig(
        host=host,
        port=port,
        username=smtp_user,
        password=smtp_pass,
        use_ssl=secure,
        use_tls=(not secure and not ignore_tls),
        from_email=from_email,
        from_name=os.environ.get("FROM_NAME", "Valtry"),
        connect_timeout_seconds=timeout_s,
        send_timeout_seconds=timeout_s,
    )
    return SMTPProvider(cfg)


def main() -> int:
    parser = argparse.ArgumentParser(description="Test Valtry Python SDK locally using .env")
    parser.add_argument(
        "--env",
        default=str(Path(__file__).resolve().parents[2] / ".env"),
        help="Path to .env file (defaults to repository root .env)",
    )
    parser.add_argument(
        "--db",
        default=str(Path(__file__).resolve().parents[1] / "valtry_local_test.db"),
        help="SQLite DB path for Python local testing (separate from Node.js valtry.db)",
    )
    parser.add_argument("--to", help="Recipient email address for live SMTP test")
    parser.add_argument("--dry-run", action="store_true", help="Run without sending real email")
    parser.add_argument("--send-only", action="store_true", help="Send OTP without interactive prompt")
    parser.add_argument("--purpose", default="email_verification", help="OTP purpose")
    args = parser.parse_args()

    load_dotenv_file(Path(args.env))

    secret_key = os.environ.get("OTP_PEPPER")
    if not secret_key or len(secret_key) < 16:
        print("Error: OTP_PEPPER must be set in .env (min 16 chars).", file=sys.stderr)
        return 1

    recipient = args.to or os.environ.get("SMTP_USER")
    if not recipient:
        print("Error: Pass --to you@example.com", file=sys.stderr)
        return 1

    from_email = os.environ.get("FROM_EMAIL") or os.environ.get("SMTP_USER") or "no-reply@example.com"
    store = SQLiteStore(f"sqlite:///{args.db}")
    provider: EmailProvider = DryRunMailer() if args.dry_run else build_smtp_provider()

    config = ValtryConfig(
        project_id="valtry-local-test",
        secret_key=secret_key,
        otp_policy=OTPPolicy(
            length=6,
            ttl_seconds=300,
            max_attempts=5,
            resend_cooldown_seconds=0 if args.dry_run else 30,
        ),
        email_config=EmailConfig(
            from_email=from_email,
            from_name=os.environ.get("FROM_NAME", "Valtry"),
            app_name="Valtry",
        ),
    )

    with Valtry(
        email_provider=provider,
        otp_store=store,
        config=config,
        logger=RedactingLogger(),
    ) as client:
        print(f"Using SQLite DB: {args.db}")
        print(f"Using provider : {provider.name}")
        sent = client.send_otp(recipient, purpose=args.purpose, ip_address="127.0.0.1")
        print(f"OTP issued     : otp_id={sent.otp_id} status={sent.delivery_status.value} msg_id={sent.message_id}")
        print(f"Expires at     : {sent.expires_at.isoformat()}")

        if args.dry_run:
            assert isinstance(provider, DryRunMailer) and provider.last_message is not None
            import re
            match = re.search(r"\b(\d{6})\b", provider.last_message.text_body)
            assert match is not None
            verified = client.verify_otp(recipient, match.group(1), purpose=args.purpose)
            print(f"[DRY RUN] Verified: {verified.verified}")
            return 0

        if args.send_only:
            return 0

        try:
            code = input(f"Enter the 6-digit OTP sent to {recipient}: ").strip()
            verified = client.verify_otp(recipient, code, purpose=args.purpose)
            print(f"SUCCESS: verified={verified.verified} otp_id={verified.otp_id}")
            return 0
        except OTPError as exc:
            print(f"FAILED: {exc.safe_message} (code={exc.code})", file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
