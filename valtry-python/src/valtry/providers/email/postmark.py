"""EXPERIMENTAL (not live-tested): Optional Postmark API email provider (requires `pip install valtry[postmark]`)."""

from __future__ import annotations

from valtry.exceptions import (
    ConfigurationError,
    EmailAuthenticationError,
    EmailDeliveryError,
    EmailTimeoutError,
)
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider

_POSTMARK_URL = "https://api.postmarkapp.com/email"


def _import_httpx():
    try:
        import httpx  # type: ignore[import-untyped]
        return httpx
    except ImportError as exc:
        raise ConfigurationError(
            "PostmarkProvider requires httpx. Install with: pip install valtry[postmark]"
        ) from exc


def _build_payload(message: EmailMessage) -> dict:
    from_addr = (
        f"{message.from_name} <{message.from_email}>" if message.from_name else message.from_email
    )
    payload: dict = {
        "From": from_addr,
        "To": message.to_email,
        "Subject": message.subject,
        "TextBody": message.text_body,
        "HtmlBody": message.html_body,
    }
    if message.reply_to:
        payload["ReplyTo"] = message.reply_to
    return payload


class PostmarkProvider(EmailProvider):
    """Postmark HTTP API email provider."""

    name = "postmark"

    def __init__(self, server_token: str, *, timeout_seconds: float = 15.0, base_url: str = _POSTMARK_URL) -> None:
        if not server_token:
            raise ConfigurationError("Postmark server_token is required.")
        self._server_token = server_token
        self._timeout = timeout_seconds
        self._base_url = base_url

    def __repr__(self) -> str:
        return "PostmarkProvider(server_token=<redacted>)"

    def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        headers = {
            "X-Postmark-Server-Token": self._server_token,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        try:
            resp = httpx.post(self._base_url, json=_build_payload(message), headers=headers, timeout=self._timeout)
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("Postmark request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("Postmark network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("Postmark authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"Postmark rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        body = resp.json() if resp.content else {}
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=body.get("MessageID"),
            provider_response=body.get("Message", str(resp.status_code)),
        )


class AsyncPostmarkProvider(AsyncEmailProvider):
    """Async Postmark HTTP API email provider."""

    name = "postmark"

    def __init__(self, server_token: str, *, timeout_seconds: float = 15.0, base_url: str = _POSTMARK_URL) -> None:
        if not server_token:
            raise ConfigurationError("Postmark server_token is required.")
        self._server_token = server_token
        self._timeout = timeout_seconds
        self._base_url = base_url

    def __repr__(self) -> str:
        return "AsyncPostmarkProvider(server_token=<redacted>)"

    async def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        headers = {
            "X-Postmark-Server-Token": self._server_token,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(self._base_url, json=_build_payload(message), headers=headers)
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("Postmark request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("Postmark network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("Postmark authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"Postmark rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        body = resp.json() if resp.content else {}
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=body.get("MessageID"),
            provider_response=body.get("Message", str(resp.status_code)),
        )
