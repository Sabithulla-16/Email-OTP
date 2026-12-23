"""EXPERIMENTAL (not live-tested): Optional Azure Communication Services Email provider (requires `pip install valtry[azure-email]`)."""

from __future__ import annotations

from typing import Optional

from valtry.exceptions import ConfigurationError, EmailDeliveryError
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import EmailProvider


class AzureEmailProvider(EmailProvider):
    """Azure Communication Services Email provider."""

    name = "azure_email"

    def __init__(self, connection_string: Optional[str] = None, *, client: object = None) -> None:
        if client is not None:
            self._client = client
        else:
            if not connection_string:
                raise ConfigurationError("Azure connection_string is required.")
            try:
                from azure.communication.email import EmailClient  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ConfigurationError(
                    "AzureEmailProvider requires azure-communication-email. "
                    "Install with: pip install valtry[azure-email]"
                ) from exc
            self._client = EmailClient.from_connection_string(connection_string)

    def __repr__(self) -> str:
        return "AzureEmailProvider(connection_string=<redacted>)"

    def send(self, message: EmailMessage) -> DeliveryResult:
        payload = {
            "senderAddress": message.from_email,
            "recipients": {"to": [{"address": message.to_email}]},
            "content": {
                "subject": message.subject,
                "plainText": message.text_body,
                "html": message.html_body,
            },
        }
        if message.reply_to:
            payload["replyTo"] = [{"address": message.reply_to}]
        try:
            poller = self._client.begin_send(payload)  # type: ignore[attr-defined]
            result = poller.result()
            msg_id = result.get("id") if isinstance(result, dict) else getattr(result, "id", None)
            return DeliveryResult(
                success=True,
                provider=self.name,
                status=DeliveryStatus.SENT,
                message_id=msg_id,
                provider_response="accepted_by_azure",
            )
        except Exception as exc:
            raise EmailDeliveryError(
                "Azure Communication Services email delivery failed.",
                provider=self.name,
                retryable=True,
            ) from exc
