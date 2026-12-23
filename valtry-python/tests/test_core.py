"""Core OTP engine and lifecycle tests."""

from __future__ import annotations

import re
import unittest

from valtry import (
    DeliveryResult,
    DeliveryStatus,
    EmailConfig,
    EmailMessage,
    OTPCharset,
    OTPPolicy,
    RateLimitPolicy,
    Valtry,
    ValtryConfig,
)
from valtry.core.clock import FixedClock
from valtry.core.generator import OTPGenerator
from valtry.exceptions import (
    ConfigurationError,
    OTPAlreadyUsedError,
    OTPExpiredError,
    OTPInvalidError,
    OTPMaxAttemptsError,
    OTPSupersededError,
    RateLimitError,
    ResendCooldownError,
    ResendLimitExceededError,
)
from valtry.providers.email.base import EmailProvider
from valtry.providers.storage.sqlite import SQLiteStore


class CapturingEmailProvider(EmailProvider):
    name = "capturing"

    def __init__(self) -> None:
        self.sent: list[EmailMessage] = []

    def send(self, message: EmailMessage) -> DeliveryResult:
        self.sent.append(message)
        return DeliveryResult(
            success=True, provider=self.name, status=DeliveryStatus.SENT, message_id="msg-1"
        )

    def last_code(self, length: int = 6) -> str:
        msg = self.sent[-1]
        match = re.search(rf"\b([A-Za-z0-9]{{{length}}})\b", msg.text_body)
        assert match is not None, f"Code not found in text body: {msg.text_body!r}"
        return match.group(1)


class TestOTPGenerator(unittest.TestCase):
    def test_default_6_digit_numeric(self) -> None:
        gen = OTPGenerator()
        for _ in range(25):
            code = gen.generate()
            self.assertEqual(len(code), 6)
            self.assertTrue(code.isdigit())

    def test_alphanumeric_and_custom_charset(self) -> None:
        gen = OTPGenerator()
        alpha = gen.generate(OTPPolicy(length=8, charset=OTPCharset.ALPHANUMERIC_UPPER))
        self.assertEqual(len(alpha), 8)
        self.assertTrue(alpha.isalnum())
        self.assertEqual(alpha, alpha.upper())

        custom = gen.generate(OTPPolicy(length=10, charset=OTPCharset.CUSTOM, custom_charset="ABCDEF"))
        self.assertEqual(len(custom), 10)
        self.assertTrue(set(custom).issubset(set("ABCDEF")))

    def test_invalid_policy_raises(self) -> None:
        with self.assertRaises(ConfigurationError):
            OTPPolicy(length=2)
        with self.assertRaises(ConfigurationError):
            OTPPolicy(charset=OTPCharset.CUSTOM, custom_charset="A")
        with self.assertRaises(ConfigurationError):
            OTPPolicy(ttl_seconds=60, max_lifetime_seconds=30)
        with self.assertRaises(ConfigurationError):
            OTPPolicy(max_attempts=0)


class TestOTPLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FixedClock()
        self.store = SQLiteStore(":memory:")
        self.mailer = CapturingEmailProvider()
        self.config = ValtryConfig(
            project_id="test-app",
            secret_key="super-secret-test-pepper-key-1234",
            otp_policy=OTPPolicy(
                length=6,
                ttl_seconds=120,
                max_lifetime_seconds=600,
                max_attempts=3,
                resend_cooldown_seconds=30,
                max_resends=2,
            ),
            rate_limit_policy=RateLimitPolicy(
                email_per_hour=10,
                email_per_day=20,
                ip_per_minute=20,
                ip_per_hour=50,
                ip_per_day=100,
                verify_email_per_hour=20,
                resend_email_per_hour=10,
            ),
            email_config=EmailConfig(from_email="no-reply@valtry.test", app_name="TestApp"),
        )
        self.client = Valtry(
            email_provider=self.mailer,
            otp_store=self.store,
            config=self.config,
            clock=self.clock,
        )

    def tearDown(self) -> None:
        self.client.close()

    def test_send_and_verify_single_use(self) -> None:
        sent = self.client.send_otp("User@Example.com", purpose="login")
        self.assertTrue(sent.success)
        code = self.mailer.last_code()

        res = self.client.verify_otp("user@example.com", code, purpose="login")
        self.assertTrue(res.verified)
        self.assertEqual(res.otp_id, sent.otp_id)

        # Replay must fail.
        with self.assertRaises(OTPAlreadyUsedError):
            self.client.verify_otp("user@example.com", code, purpose="login")

    def test_wrong_code_and_max_attempts(self) -> None:
        self.client.send_otp("user@example.com")
        code = self.mailer.last_code()
        wrong = "000000" if code != "000000" else "111111"

        with self.assertRaises(OTPInvalidError) as ctx:
            self.client.verify_otp("user@example.com", wrong)
        self.assertEqual(ctx.exception.attempts_remaining, 2)

        with self.assertRaises(OTPInvalidError) as ctx:
            self.client.verify_otp("user@example.com", wrong)
        self.assertEqual(ctx.exception.attempts_remaining, 1)

        with self.assertRaises(OTPMaxAttemptsError):
            self.client.verify_otp("user@example.com", wrong)

        # Even the right code fails once exhausted.
        with self.assertRaises(OTPMaxAttemptsError):
            self.client.verify_otp("user@example.com", code)

    def test_expiration(self) -> None:
        self.client.send_otp("user@example.com")
        code = self.mailer.last_code()
        self.clock.advance(seconds=121)
        with self.assertRaises(OTPExpiredError):
            self.client.verify_otp("user@example.com", code)

    def test_resend_cooldown_invalidation_and_max_resends(self) -> None:
        first = self.client.send_otp("user@example.com")
        first_code = self.mailer.last_code()

        with self.assertRaises(ResendCooldownError):
            self.client.resend_otp("user@example.com")

        self.clock.advance(seconds=31)
        second = self.client.resend_otp("user@example.com")
        self.assertEqual(second.generation, 2)
        self.assertEqual(second.resend_count, 1)
        second_code = self.mailer.last_code()

        # First record must be superseded.
        rec1 = self.store.get_otp_by_id(first.otp_id)
        assert rec1 is not None
        self.assertEqual(rec1.status.value, "superseded")

        if first_code != second_code:
            with self.assertRaises(OTPInvalidError):
                self.client.verify_otp("user@example.com", first_code)

        # Resend #2 allowed
        self.clock.advance(seconds=31)
        third = self.client.resend_otp("user@example.com")
        self.assertEqual(third.resend_count, 2)
        third_code = self.mailer.last_code()

        # Resend #3 exceeds max_resends=2
        self.clock.advance(seconds=31)
        with self.assertRaises(ResendLimitExceededError):
            self.client.resend_otp("user@example.com")

        self.assertTrue(self.client.verify_otp("user@example.com", third_code).verified)

    def test_send_otp_while_active_cannot_reset_or_bypass_max_resends(self) -> None:
        first = self.client.send_otp("bypass@example.com")
        self.assertEqual(first.resend_count, 0)

        # Advance past cooldown and call send_otp (NOT resend_otp) twice to hit max_resends=2
        self.clock.advance(seconds=31)
        second = self.client.send_otp("bypass@example.com")
        self.assertEqual(second.resend_count, 1)

        self.clock.advance(seconds=31)
        third = self.client.send_otp("bypass@example.com")
        self.assertEqual(third.resend_count, 2)

        # Both send_otp and resend_otp must now raise ResendLimitExceededError while active
        self.clock.advance(seconds=31)
        with self.assertRaises(ResendLimitExceededError):
            self.client.send_otp("bypass@example.com")
        with self.assertRaises(ResendLimitExceededError):
            self.client.resend_otp("bypass@example.com")

        # After the active OTP expires, a fresh send_otp starts a new sequence at resend_count=0
        self.clock.advance(seconds=121)
        fresh = self.client.send_otp("bypass@example.com")
        self.assertEqual(fresh.resend_count, 0)

    def test_multiple_purposes_are_isolated(self) -> None:
        self.client.send_otp("user@example.com", purpose="login")
        login_code = self.mailer.last_code()
        self.client.send_otp("user@example.com", purpose="password_reset")
        reset_code = self.mailer.last_code()

        self.assertTrue(self.client.verify_otp("user@example.com", login_code, purpose="login").verified)
        self.assertTrue(
            self.client.verify_otp("user@example.com", reset_code, purpose="password_reset").verified
        )

    def test_persistent_rate_limit(self) -> None:
        rl_store = SQLiteStore(":memory:")
        rl_cfg = ValtryConfig(
            secret_key="super-secret-test-pepper-key-1234",
            otp_policy=OTPPolicy(resend_cooldown_seconds=0),
            rate_limit_policy=RateLimitPolicy(email_per_hour=2, email_per_day=5),
        )
        c = Valtry(email_provider=self.mailer, otp_store=rl_store, config=rl_cfg, clock=self.clock)
        try:
            c.send_otp("limited@example.com")
            c.send_otp("limited@example.com")
            with self.assertRaises(RateLimitError):
                c.send_otp("limited@example.com")
        finally:
            c.close()

    def test_superseded_status_error(self) -> None:
        r = self.client.send_otp("sup@example.com")
        self.client.cleanup_expired()
        # Manually supersede all pending
        rec = self.store.get_otp_by_id(r.otp_id)
        assert rec is not None
        self.store.invalidate_previous(
            project_id=rec.project_id,
            email_hash=rec.email_hash,
            purpose=rec.purpose,
            now=self.clock.now(),
        )
        with self.assertRaises(OTPSupersededError):
            self.client.verify_otp("sup@example.com", "123456")


if __name__ == "__main__":
    unittest.main()
