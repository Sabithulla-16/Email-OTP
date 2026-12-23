"""EXPERIMENTAL (not live-tested): Optional SendGrid API email provider (requires `pip install valtry[sendgrid]`)."""

from __future__ import annotations

from typing import Optional

from valtry.exceptions import (
    ConfigurationError,
    EmailAuthenticationError,
    EmailDeliveryError,
    EmailTimeoutError,
)
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider

_SENDGRID_URL = "https://api.sendgrid.com/v3/mail/send"


def _build_payload(message: EmailMessage) -> dict:
    payload: dict = {
        "personalizations": [{"to": [{"email": message.to_email}]}],
        "from": {"email": message.from_email},
        "subject": message.subject,
        "content": [
            {"type": "text/plain", "value": message.text_body},
            {"type": "text/html", "value": message.html_body},
        ],
    }
    if message.from_name:
        payload["from"]["name"] = message.from_name
    if message.reply_to:
        payload["reply_to"] = {"email": message.reply_to}
    return payload


def _import_httpx():
    try:
        import httpx  # type: ignore[import-untyped]
        return httpx
    except ImportError as exc:
        raise ConfigurationError(
            "SendGridProvider requires httpx. Install with: pip install valtry[sendgrid]"
        ) from exc


class SendGridProvider(EmailProvider):
    """SendGrid REST API v3 email provider."""

    name = "sendgrid"

    def __init__(self, api_key: str, *, timeout_seconds: float = 15.0, base_url: str = _SENDGRID_URL) -> None:
        if not api_key:
            raise ConfigurationError("SendGrid api_key is required.")
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._base_url = base_url

    def __repr__(self) -> str:
        return "SendGridProvider(api_key=<redacted>)"

    def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            resp = httpx.post(self._base_url, json=_build_payload(message), headers=headers, timeout=self._timeout)
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("SendGrid request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("SendGrid network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("SendGrid authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"SendGrid rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=resp.headers.get("X-Message-Id"),
            provider_response=str(resp.status_code),
        )


class AsyncSendGridProvider(AsyncEmailProvider):
    """Async SendGrid REST API v3 email provider."""

    name = "sendgrid"

    def __init__(self, api_key: str, *, timeout_seconds: float = 15.0, base_url: str = _SENDGRID_URL) -> None:
        if not api_key:
            raise ConfigurationError("SendGrid api_key is required.")
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._base_url = base_url

    def __repr__(self) -> str:
        return "AsyncSendGridProvider(api_key=<redacted>)"

    async def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(self._base_url, json=_build_payload(message), headers=headers)
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("SendGrid request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("SendGrid network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("SendGrid authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"SendGrid rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=resp.headers.get("X-Message-Id"),
            provider_response=str(resp.status_code),
        )
