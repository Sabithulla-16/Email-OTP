"""EXPERIMENTAL (not live-tested): Optional Resend API email provider (requires `pip install valtry[resend]`)."""

from __future__ import annotations

from valtry.exceptions import (
    ConfigurationError,
    EmailAuthenticationError,
    EmailDeliveryError,
    EmailTimeoutError,
)
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider

_RESEND_URL = "https://api.resend.com/emails"


def _import_httpx():
    try:
        import httpx  # type: ignore[import-untyped]
        return httpx
    except ImportError as exc:
        raise ConfigurationError(
            "ResendProvider requires httpx. Install with: pip install valtry[resend]"
        ) from exc


def _build_payload(message: EmailMessage) -> dict:
    from_addr = (
        f"{message.from_name} <{message.from_email}>" if message.from_name else message.from_email
    )
    payload: dict = {
        "from": from_addr,
        "to": [message.to_email],
        "subject": message.subject,
        "text": message.text_body,
        "html": message.html_body,
    }
    if message.reply_to:
        payload["reply_to"] = message.reply_to
    return payload


class ResendProvider(EmailProvider):
    """Resend HTTP API email provider."""

    name = "resend"

    def __init__(self, api_key: str, *, timeout_seconds: float = 15.0, base_url: str = _RESEND_URL) -> None:
        if not api_key:
            raise ConfigurationError("Resend api_key is required.")
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._base_url = base_url

    def __repr__(self) -> str:
        return "ResendProvider(api_key=<redacted>)"

    def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        headers = {"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"}
        try:
            resp = httpx.post(self._base_url, json=_build_payload(message), headers=headers, timeout=self._timeout)
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("Resend request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("Resend network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("Resend authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"Resend rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        body = resp.json() if resp.content else {}
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=body.get("id"),
            provider_response=str(resp.status_code),
        )


class AsyncResendProvider(AsyncEmailProvider):
    """Async Resend HTTP API email provider."""

    name = "resend"

    def __init__(self, api_key: str, *, timeout_seconds: float = 15.0, base_url: str = _RESEND_URL) -> None:
        if not api_key:
            raise ConfigurationError("Resend api_key is required.")
        self._api_key = api_key
        self._timeout = timeout_seconds
        self._base_url = base_url

    def __repr__(self) -> str:
        return "AsyncResendProvider(api_key=<redacted>)"

    async def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        headers = {"Authorization": f"Bearer {self._api_key}", "Content-Type": "application/json"}
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(self._base_url, json=_build_payload(message), headers=headers)
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("Resend request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("Resend network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("Resend authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"Resend rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        body = resp.json() if resp.content else {}
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=body.get("id"),
            provider_response=str(resp.status_code),
        )
