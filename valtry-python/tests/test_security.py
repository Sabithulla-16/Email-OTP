"""Security requirements tests."""

from __future__ import annotations

import logging
import re
import unittest
from datetime import datetime
from typing import Any, List, Optional

from valtry import (
    DeliveryResult,
    DeliveryStatus,
    EmailMessage,
    OTPPolicy,
    StorageCapabilities,
    Valtry,
    ValtryConfig,
)
from valtry.core.logger import RedactingLogger, redact_dict
from valtry.core.security import constant_time_equals, generate_secret_key, hash_otp
from valtry.exceptions import OTPInvalidError, UnsupportedCapabilityError
from valtry.models import CleanupResult, OTPRecord, VerificationOutcome
from valtry.providers.email.base import EmailProvider
from valtry.providers.email.smtp import SMTPConfig
from valtry.providers.storage.base import OTPStore
from valtry.providers.storage.sqlite import SQLiteStore
from valtry.utils.validation import mask_secret, redact_database_url


class _CaptureMailer(EmailProvider):
    name = "capture"

    def __init__(self) -> None:
        self.messages: list[EmailMessage] = []

    def send(self, message: EmailMessage) -> DeliveryResult:
        self.messages.append(message)
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)


class _NonAtomicStore(OTPStore):
    @property
    def capabilities(self) -> StorageCapabilities:
        return StorageCapabilities(atomic_verify=False, transactional_rate_limit=False)

    def initialize(self) -> None: ...
    def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None: ...
    def get_latest_active_otp(self, *, project_id: str, email_hash: str, purpose: str) -> Optional[OTPRecord]:
        return None
    def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]:
        return None
    def invalidate_previous(self, *, project_id: str, email_hash: str, purpose: str, now: datetime) -> int:
        return 0
    def atomic_verify_and_consume(self, *, project_id: str, email_hash: str, purpose: str, candidate_hash_fn: Any, now: datetime) -> VerificationOutcome:
        raise NotImplementedError
    def cleanup_expired(self, *, now: datetime, retention_days: int = 30) -> CleanupResult:
        return CleanupResult()


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.records: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(self.format(record))


class TestSecurity(unittest.TestCase):
    def test_no_plaintext_otp_persisted_in_sqlite(self) -> None:
        store = SQLiteStore(":memory:")
        mailer = _CaptureMailer()
        client = Valtry(
            email_provider=mailer,
            otp_store=store,
            config=ValtryConfig(secret_key=generate_secret_key()),
        )
        try:
            sent = client.send_otp("sec@example.com")
            code = re.search(r"\b(\d{6})\b", mailer.messages[0].text_body).group(1)  # type: ignore[union-attr]
            record = store.get_otp_by_id(sent.otp_id)
            assert record is not None
            self.assertNotEqual(record.otp_hash, code)
            self.assertNotIn(code, record.otp_hash)
            # Also verify no audit event contains the code
            for ev in store.list_events():
                self.assertNotIn(code, str(ev.metadata))
        finally:
            client.close()

    def test_generation_bound_hash_prevents_collisions(self) -> None:
        key = generate_secret_key()
        h1 = hash_otp(key, project_id="p1", otp_id="id1", generation=1, code="123456")
        h2 = hash_otp(key, project_id="p1", otp_id="id1", generation=2, code="123456")
        h3 = hash_otp(key, project_id="p2", otp_id="id1", generation=1, code="123456")
        self.assertFalse(constant_time_equals(h1, h2))
        self.assertFalse(constant_time_equals(h1, h3))
        self.assertTrue(constant_time_equals(h1, h1))

    def test_redaction_and_safe_repr(self) -> None:
        scrubbed = redact_dict(
            {
                "otp": "123456",
                "password": "secret-password",
                "api_key": "vlt_live_abc123",
                "note": "Authorization Bearer super.jwt.token",
                "purpose": "login",
            }
        )
        self.assertEqual(scrubbed["otp"], "<redacted>")
        self.assertEqual(scrubbed["password"], "<redacted>")
        self.assertEqual(scrubbed["api_key"], "<redacted>")
        self.assertNotIn("super.jwt.token", scrubbed["note"])
        self.assertEqual(scrubbed["purpose"], "login")

        msg = EmailMessage(
            to_email="a@b.com",
            from_email="no-reply@b.com",
            subject="Code",
            text_body="Your code is 998877",
            html_body="<p>998877</p>",
        )
        self.assertNotIn("998877", repr(msg))

        smtp_cfg = SMTPConfig(host="smtp.example.com", username="u", password="smtp-secret-value")
        self.assertNotIn("smtp-secret-value", repr(smtp_cfg))

        self.assertNotIn(
            "mysecret", redact_database_url("postgresql://admin:mysecret@db.host:5432/valtry")
        )
        self.assertEqual(mask_secret("abcdef123456"), "abcd***")

    def test_non_atomic_custom_adapter_rejected(self) -> None:
        with self.assertRaises(UnsupportedCapabilityError):
            Valtry(
                email_provider=_CaptureMailer(),
                otp_store=_NonAtomicStore(),
                config=ValtryConfig(secret_key=generate_secret_key()),
            )

    def test_missing_secret_key_raises_for_sync_and_async(self) -> None:
        from valtry import AsyncValtry
        from valtry.exceptions import ConfigurationError
        from valtry.providers.email.base import AsyncEmailProvider
        from valtry.providers.storage.sqlite import AsyncSQLiteStore

        class _AsyncMailer(AsyncEmailProvider):
            name = "async_noop"

            async def send(self, message: EmailMessage) -> DeliveryResult:
                return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)

        store = SQLiteStore(":memory:")
        try:
            with self.assertRaises(ConfigurationError):
                Valtry(email_provider=_CaptureMailer(), otp_store=store)
            with self.assertRaises(ConfigurationError):
                Valtry(email_provider=_CaptureMailer(), otp_store=store, config=ValtryConfig())
        finally:
            store.close()

        async_store = AsyncSQLiteStore(":memory:")
        with self.assertRaises(ConfigurationError):
            AsyncValtry(email_provider=_AsyncMailer(), otp_store=async_store)
        with self.assertRaises(ConfigurationError):
            AsyncValtry(email_provider=_AsyncMailer(), otp_store=async_store, config=ValtryConfig())

    def test_examples_and_readme_pass_secret_key(self) -> None:
        from pathlib import Path

        root = Path(__file__).resolve().parents[1]
        for example_name in (
            "quickstart_sqlite_smtp.py",
            "async_example.py",
            "custom_email_provider.py",
            "fastapi_example.py",
            "test_with_env.py",
        ):
            content = (root / "examples" / example_name).read_text(encoding="utf-8")
            self.assertIn("secret_key=", content, f"{example_name} must pass secret_key")

        readme = (root / "README.md").read_text(encoding="utf-8")
        # Both self-hosted Valtry(...) and AsyncValtry(...) snippets must include secret_key=
        self.assertGreaterEqual(readme.count("secret_key="), 2)

    def test_enumeration_safe_errors(self) -> None:
        store = SQLiteStore(":memory:")
        client = Valtry(
            email_provider=_CaptureMailer(),
            otp_store=store,
            config=ValtryConfig(
                secret_key=generate_secret_key(),
                enumeration_safe_errors=True,
                otp_policy=OTPPolicy(max_attempts=2),
            ),
        )
        try:
            with self.assertRaises(OTPInvalidError) as ctx:
                client.verify_otp("missing@example.com", "123456")
            self.assertEqual(ctx.exception.safe_message, "Invalid or expired verification code.")
        finally:
            client.close()

    def test_redacting_logger_scrubs_output(self) -> None:
        raw_logger = logging.getLogger("valtry.test.redacting")
        raw_logger.setLevel(logging.DEBUG)
        handler = _ListHandler()
        raw_logger.addHandler(handler)
        try:
            logger = RedactingLogger(raw_logger)
            logger.info("event", otp="654321", token="vlt_live_secretvalue")
            joined = " ".join(handler.records)
            self.assertNotIn("654321", joined)
            self.assertNotIn("vlt_live_secretvalue", joined)
        finally:
            raw_logger.removeHandler(handler)


if __name__ == "__main__":
    unittest.main()
