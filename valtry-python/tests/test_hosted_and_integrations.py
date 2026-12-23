"""Tests for HostedValtryClient and optional framework integrations."""

from __future__ import annotations

import json
import re
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

from valtry import DeliveryResult, DeliveryStatus, EmailMessage, Valtry
from valtry.exceptions import ConfigurationError, HostedAPIError
from valtry.integrations.django import DjangoValtryService
from valtry.providers.email.base import EmailProvider
from valtry.providers.storage.sqlite import SQLiteStore


class _MemMailer(EmailProvider):
    name = "mem"

    def __init__(self) -> None:
        self.last_msg: EmailMessage | None = None

    def send(self, message: EmailMessage) -> DeliveryResult:
        self.last_msg = message
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)


class _MockHostedHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return None

    def _send_json(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 0:
            self.rfile.read(length)
        if self.headers.get("X-API-Key") != "vlt_live_valid":
            self._send_json(401, {"error": {"code": "unauthorized", "message": "Invalid API key"}})
            return
        if self.path == "/v1/otp/send":
            self._send_json(
                202,
                {
                    "success": True,
                    "otp_id": "otp_123",
                    "expires_at": "2026-12-23T19:00:00Z",
                    "resend_available_at": "2026-12-23T18:56:00Z",
                    "delivery_status": "queued",
                    "generation": 1,
                },
            )
            return
        if self.path == "/v1/otp/verify":
            self._send_json(200, {"verified": True, "otp_id": "otp_123"})
            return
        self._send_json(404, {"error": {"message": "Not found"}})

    def do_GET(self) -> None:
        if self.path == "/v1/usage":
            self._send_json(
                200,
                {
                    "project_id": "proj_1",
                    "period": "monthly",
                    "sent_count": 42,
                    "verified_count": 39,
                    "limit": 1000,
                    "remaining": 958,
                },
            )
            return
        self._send_json(404, {"error": {"message": "Not found"}})


class TestHostedAndIntegrations(unittest.TestCase):
    def test_hosted_client_roundtrip_and_redaction(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _MockHostedHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            client = Valtry.hosted(
                api_key="vlt_live_valid", base_url=f"http://127.0.0.1:{port}/v1"
            )
            self.assertNotIn("vlt_live_valid", repr(client))

            sent = client.send_otp("user@example.com")
            self.assertTrue(sent.success)
            self.assertEqual(sent.otp_id, "otp_123")

            verified = client.verify_otp("user@example.com", "123456")
            self.assertTrue(verified.verified)

            usage = client.get_usage()
            self.assertEqual(usage.sent_count, 42)
            self.assertEqual(usage.remaining, 958)

            bad = Valtry.hosted(api_key="wrong", base_url=f"http://127.0.0.1:{port}/v1")
            with self.assertRaises(HostedAPIError) as ctx:
                bad.send_otp("user@example.com")
            self.assertEqual(ctx.exception.status_code, 401)
        finally:
            server.shutdown()
            server.server_close()

    def test_hosted_requires_api_key(self) -> None:
        with self.assertRaises(ConfigurationError):
            Valtry.hosted(api_key="")

    def test_django_service_from_settings(self) -> None:
        mailer = _MemMailer()
        store = SQLiteStore(":memory:")
        fake_settings = SimpleNamespace(
            VALTRY={
                "OTP_STORE": store,
                "EMAIL_PROVIDER": mailer,
                "PROJECT_ID": "django-test",
                "SECRET_KEY": "django-secret-key-for-testing-123",
                "APP_NAME": "DjangoApp",
            }
        )
        svc = DjangoValtryService.from_django_settings(fake_settings)
        try:
            svc.send_registration_otp("new@example.com")
            code = re.search(r"\b(\d{6})\b", mailer.last_msg.text_body).group(1)  # type: ignore[union-attr]
            res = svc.verify_registration_otp("new@example.com", code)
            self.assertTrue(res.verified)
            self.assertEqual(res.purpose, "registration")
        finally:
            svc.client.close()

    def test_untested_integrations_marked_experimental(self) -> None:
        import importlib
        from pathlib import Path

        experimental_modules = (
            "valtry.providers.storage.postgres",
            "valtry.providers.storage.mysql",
            "valtry.providers.storage.mariadb",
            "valtry.providers.storage.mssql",
            "valtry.providers.email.ses",
            "valtry.providers.email.sendgrid",
            "valtry.providers.email.mailgun",
            "valtry.providers.email.resend",
            "valtry.providers.email.postmark",
            "valtry.providers.email.azure",
            "valtry.integrations.fastapi",
            "valtry.integrations.flask",
        )
        for mod_name in experimental_modules:
            mod = importlib.import_module(mod_name)
            doc = (mod.__doc__ or "").upper()
            self.assertIn("EXPERIMENTAL", doc, f"{mod_name} must be marked EXPERIMENTAL")

        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        self.assertIn("experimental", readme.lower())

    def test_fastapi_routes_send_resend_verify(self) -> None:
        try:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
        except ImportError:
            self.skipTest("fastapi or httpx not installed")

        from valtry import AsyncValtry, OTPPolicy, RateLimitPolicy, ValtryConfig
        from valtry.integrations.fastapi import create_otp_router
        from valtry.providers.email.base import AsyncEmailProvider
        from valtry.providers.storage.sqlite import AsyncSQLiteStore

        class _AsyncMemMailer(AsyncEmailProvider):
            name = "async_mem"

            def __init__(self) -> None:
                self.last_msg: EmailMessage | None = None

            async def send(self, message: EmailMessage) -> DeliveryResult:
                self.last_msg = message
                return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)

        mailer = _AsyncMemMailer()
        client = AsyncValtry(
            email_provider=mailer,
            otp_store=AsyncSQLiteStore(":memory:"),
            config=ValtryConfig(
                project_id="fastapi-regression",
                secret_key="fastapi-secret-key-for-testing-123",
                otp_policy=OTPPolicy(resend_cooldown_seconds=0, max_resends=3),
                rate_limit_policy=RateLimitPolicy(email_per_hour=5, enabled=True),
            ),
        )
        app = FastAPI()
        app.include_router(create_otp_router(lambda: client))

        with TestClient(app) as tc:
            send_res = tc.post("/otp/send", json={"email": "user@example.com", "purpose": "login"})
            self.assertEqual(send_res.status_code, 202, send_res.text)
            self.assertTrue(send_res.json()["success"])

            resend_res = tc.post("/otp/resend", json={"email": "user@example.com", "purpose": "login"})
            self.assertEqual(resend_res.status_code, 202, resend_res.text)
            self.assertEqual(resend_res.json()["generation"], 2)

            code = re.search(r"\b(\d{6})\b", mailer.last_msg.text_body).group(1)  # type: ignore[union-attr]
            verify_res = tc.post(
                "/otp/verify",
                json={"email": "user@example.com", "code": code, "purpose": "login"},
            )
            self.assertEqual(verify_res.status_code, 200, verify_res.text)
            self.assertTrue(verify_res.json()["verified"])


if __name__ == "__main__":
    unittest.main()
