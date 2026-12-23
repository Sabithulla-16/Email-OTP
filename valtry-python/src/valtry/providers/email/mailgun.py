"""EXPERIMENTAL (not live-tested): Optional Mailgun API email provider (requires `pip install valtry[mailgun]`)."""

from __future__ import annotations

from valtry.exceptions import (
    ConfigurationError,
    EmailAuthenticationError,
    EmailDeliveryError,
    EmailTimeoutError,
)
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider


def _import_httpx():
    try:
        import httpx  # type: ignore[import-untyped]
        return httpx
    except ImportError as exc:
        raise ConfigurationError(
            "MailgunProvider requires httpx. Install with: pip install valtry[mailgun]"
        ) from exc


def _build_form(message: EmailMessage) -> dict:
    from_addr = (
        f"{message.from_name} <{message.from_email}>" if message.from_name else message.from_email
    )
    data = {
        "from": from_addr,
        "to": message.to_email,
        "subject": message.subject,
        "text": message.text_body,
        "html": message.html_body,
    }
    if message.reply_to:
        data["h:Reply-To"] = message.reply_to
    return data


class MailgunProvider(EmailProvider):
    """Mailgun HTTP API email provider."""

    name = "mailgun"

    def __init__(
        self,
        api_key: str,
        domain: str,
        *,
        base_url: str = "https://api.mailgun.net/v3",
        timeout_seconds: float = 15.0,
    ) -> None:
        if not api_key or not domain:
            raise ConfigurationError("Mailgun api_key and domain are required.")
        self._api_key = api_key
        self._url = f"{base_url.rstrip('/')}/{domain}/messages"
        self._timeout = timeout_seconds

    def __repr__(self) -> str:
        return "MailgunProvider(api_key=<redacted>)"

    def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        try:
            resp = httpx.post(
                self._url,
                auth=("api", self._api_key),
                data=_build_form(message),
                timeout=self._timeout,
            )
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("Mailgun request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("Mailgun network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("Mailgun authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"Mailgun rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        body = resp.json() if resp.content else {}
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=body.get("id"),
            provider_response=body.get("message", str(resp.status_code)),
        )


class AsyncMailgunProvider(AsyncEmailProvider):
    """Async Mailgun HTTP API email provider."""

    name = "mailgun"

    def __init__(
        self,
        api_key: str,
        domain: str,
        *,
        base_url: str = "https://api.mailgun.net/v3",
        timeout_seconds: float = 15.0,
    ) -> None:
        if not api_key or not domain:
            raise ConfigurationError("Mailgun api_key and domain are required.")
        self._api_key = api_key
        self._url = f"{base_url.rstrip('/')}/{domain}/messages"
        self._timeout = timeout_seconds

    def __repr__(self) -> str:
        return "AsyncMailgunProvider(api_key=<redacted>)"

    async def send(self, message: EmailMessage) -> DeliveryResult:
        httpx = _import_httpx()
        try:
            async with httpx.AsyncClient(timeout=self._timeout) as client:
                resp = await client.post(
                    self._url,
                    auth=("api", self._api_key),
                    data=_build_form(message),
                )
        except httpx.TimeoutException as exc:
            raise EmailTimeoutError("Mailgun request timed out.", provider=self.name) from exc
        except httpx.HTTPError as exc:
            raise EmailDeliveryError("Mailgun network error.", provider=self.name, retryable=True) from exc

        if resp.status_code in (401, 403):
            raise EmailAuthenticationError("Mailgun authentication failed.", provider=self.name)
        if resp.status_code >= 400:
            raise EmailDeliveryError(
                f"Mailgun rejected request ({resp.status_code}).",
                provider=self.name,
                retryable=resp.status_code >= 500 or resp.status_code == 429,
            )
        body = resp.json() if resp.content else {}
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id=body.get("id"),
            provider_response=body.get("message", str(resp.status_code)),
        )
