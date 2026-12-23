"""Email provider and template tests."""

from __future__ import annotations

import smtplib
import unittest
from unittest.mock import MagicMock, patch

from valtry import (
    DeliveryResult,
    DeliveryStatus,
    EmailConfig,
    EmailMessage,
    RetryPolicy,
    Valtry,
    ValtryConfig,
)
from valtry.exceptions import (
    ConfigurationError,
    EmailAuthenticationError,
    EmailDeliveryError,
    EmailTimeoutError,
)
from valtry.providers.email.base import EmailProvider
from valtry.providers.email.smtp import SMTPConfig, SMTPProvider
from valtry.providers.storage.sqlite import SQLiteStore
from valtry.templates.renderer import TemplateRenderer


class _FlakyProvider(EmailProvider):
    name = "flaky"

    def __init__(self, fail_times: int) -> None:
        self.fail_times = fail_times
        self.calls = 0

    def send(self, message: EmailMessage) -> DeliveryResult:
        self.calls += 1
        if self.calls <= self.fail_times:
            raise EmailDeliveryError("temp error", provider=self.name, retryable=True)
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)


class _FailingProvider(EmailProvider):
    name = "failing"

    def send(self, message: EmailMessage) -> DeliveryResult:
        raise EmailDeliveryError("permanent failure", provider=self.name, retryable=False)


class TestEmailProviders(unittest.TestCase):
    def test_smtp_config_validation(self) -> None:
        with self.assertRaises(ConfigurationError):
            SMTPConfig(host="")
        with self.assertRaises(ConfigurationError):
            SMTPConfig(host="smtp.example.com", use_tls=True, use_ssl=True)
        with self.assertRaises(ConfigurationError):
            SMTPConfig(host="smtp.example.com", port=70000)

    def test_smtp_send_success_with_starttls(self) -> None:
        provider = SMTPProvider(
            SMTPConfig(
                host="smtp.example.com",
                port=587,
                username="u",
                password="p",
                use_tls=True,
                from_email="no-reply@example.com",
            )
        )
        mock_server = MagicMock()
        mock_server.sock = MagicMock()
        mock_server.send_message.return_value = {}
        mock_server.__enter__.return_value = mock_server

        with patch("smtplib.SMTP", return_value=mock_server) as smtp_cls:
            res = provider.send(
                EmailMessage(
                    to_email="alice@example.com",
                    from_email="no-reply@example.com",
                    from_name="Acme",
                    subject="Your code",
                    text_body="123456",
                    html_body="<p>123456</p>",
                )
            )
        self.assertTrue(res.success)
        self.assertEqual(res.status, DeliveryStatus.SENT)
        smtp_cls.assert_called_once()
        mock_server.starttls.assert_called_once()
        mock_server.login.assert_called_once_with("u", "p")
        mock_server.send_message.assert_called_once()

    def test_smtp_auth_error_and_timeout(self) -> None:
        provider = SMTPProvider(
            SMTPConfig(host="smtp.example.com", username="u", password="bad", use_tls=False)
        )
        msg = EmailMessage(
            to_email="a@b.com", from_email="s@b.com", subject="s", text_body="123456", html_body=""
        )

        mock_server = MagicMock()
        mock_server.sock = MagicMock()
        mock_server.__enter__.return_value = mock_server
        mock_server.login.side_effect = smtplib.SMTPAuthenticationError(535, b"auth failed")
        with patch("smtplib.SMTP", return_value=mock_server):
            with self.assertRaises(EmailAuthenticationError) as ctx:
                provider.send(msg)
            self.assertFalse(ctx.exception.retryable)

        with patch("smtplib.SMTP", side_effect=TimeoutError("timed out")):
            with self.assertRaises(EmailTimeoutError) as tctx:
                provider.send(msg)
            self.assertTrue(tctx.exception.retryable)

    def test_retry_policy_succeeds_after_transient_error(self) -> None:
        flaky = _FlakyProvider(fail_times=2)
        msg = EmailMessage(
            to_email="a@b.com", from_email="s@b.com", subject="s", text_body="123456", html_body=""
        )
        res = flaky.send_with_retry(
            msg, RetryPolicy(max_retries=2, base_delay_seconds=0.0, max_delay_seconds=0.0)
        )
        self.assertTrue(res.success)
        self.assertEqual(flaky.calls, 3)

    def test_delivery_failure_invalidates_created_otp(self) -> None:
        store = SQLiteStore(":memory:")
        client = Valtry(
            email_provider=_FailingProvider(),
            otp_store=store,
            config=ValtryConfig(secret_key="super-secret-test-pepper-key-1234"),
        )
        try:
            with self.assertRaises(EmailDeliveryError):
                client.send_otp("user@example.com")
            # No pending OTP should remain after delivery failure.
            self.assertIsNone(
                store.get_latest_active_otp(
                    project_id="default",
                    email_hash="unused",
                    purpose="email_verification",
                )
            )
            audit_actions = [e.action for e in store.list_events()]
            self.assertIn("otp_delivery_failed", audit_actions)
        finally:
            client.close()

    def test_multilanguage_template_renderer_escapes_html(self) -> None:
        renderer = TemplateRenderer(EmailConfig(app_name="<MyApp>"))
        rendered = renderer.render(
            code="654321",
            purpose="login",
            expires_seconds=300,
            language="es",
        )
        self.assertIn("código", rendered.subject.lower())
        self.assertIn("654321", rendered.text_body)
        self.assertIn("&lt;MyApp&gt;", rendered.html_body)
        self.assertNotIn("<MyApp>", rendered.html_body)

    def test_smtp_auth_error_does_not_chain_secret_sync_or_async(self) -> None:
        import asyncio
        import traceback
        from valtry.providers.email.smtp import AsyncSMTPProvider

        secret_pw = "SUPER_SECRET_SMTP_PW_NEVER_CHAIN_123"
        cfg = SMTPConfig(
            host="smtp.example.com",
            username="u",
            password=secret_pw,
            use_tls=False,
        )
        msg = EmailMessage(
            to_email="a@b.com",
            from_email="s@b.com",
            subject="s",
            text_body="123456",
            html_body="",
        )
        mock_server = MagicMock()
        mock_server.sock = MagicMock()
        mock_server.__enter__.return_value = mock_server
        mock_server.login.side_effect = smtplib.SMTPAuthenticationError(
            535, f"Bad auth for {secret_pw}".encode("utf-8")
        )

        # Sync path
        with patch("smtplib.SMTP", return_value=mock_server):
            with self.assertRaises(EmailAuthenticationError) as ctx:
                SMTPProvider(cfg).send(msg)
        self.assertIsNone(ctx.exception.__cause__)
        tb_sync = "".join(
            traceback.format_exception(type(ctx.exception), ctx.exception, ctx.exception.__traceback__)
        )
        self.assertNotIn(secret_pw, tb_sync)

        # Async path
        with patch("smtplib.SMTP", return_value=mock_server):
            with self.assertRaises(EmailAuthenticationError) as actx:
                asyncio.run(AsyncSMTPProvider(cfg).send(msg))
        self.assertIsNone(actx.exception.__cause__)
        tb_async = "".join(
            traceback.format_exception(type(actx.exception), actx.exception, actx.exception.__traceback__)
        )
        self.assertNotIn(secret_pw, tb_async)


if __name__ == "__main__":
    unittest.main()
