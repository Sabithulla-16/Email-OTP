"""EXPERIMENTAL (not live-tested): Optional Amazon SES email provider (requires `pip install valtry[ses]`)."""

from __future__ import annotations

from typing import Optional

from valtry.exceptions import (
    ConfigurationError,
    EmailDeliveryError,
)
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import EmailProvider


class AmazonSESProvider(EmailProvider):
    """Amazon Simple Email Service (SES) provider using boto3."""

    name = "amazon_ses"

    def __init__(
        self,
        *,
        region_name: str = "us-east-1",
        aws_access_key_id: Optional[str] = None,
        aws_secret_access_key: Optional[str] = None,
        configuration_set_name: Optional[str] = None,
        client: object = None,
    ) -> None:
        self._configuration_set_name = configuration_set_name
        if client is not None:
            self._client = client
        else:
            try:
                import boto3  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ConfigurationError(
                    "AmazonSESProvider requires boto3. Install with: pip install valtry[ses]"
                ) from exc
            self._client = boto3.client(
                "ses",
                region_name=region_name,
                aws_access_key_id=aws_access_key_id,
                aws_secret_access_key=aws_secret_access_key,
            )

    def send(self, message: EmailMessage) -> DeliveryResult:
        source = (
            f"{message.from_name} <{message.from_email}>"
            if message.from_name
            else message.from_email
        )
        kwargs: dict = {
            "Source": source,
            "Destination": {"ToAddresses": [message.to_email]},
            "Message": {
                "Subject": {"Data": message.subject, "Charset": "UTF-8"},
                "Body": {
                    "Text": {"Data": message.text_body, "Charset": "UTF-8"},
                    "Html": {"Data": message.html_body, "Charset": "UTF-8"},
                },
            },
        }
        if message.reply_to:
            kwargs["ReplyToAddresses"] = [message.reply_to]
        if self._configuration_set_name:
            kwargs["ConfigurationSetName"] = self._configuration_set_name

        try:
            response = self._client.send_email(**kwargs)  # type: ignore[attr-defined]
            return DeliveryResult(
                success=True,
                provider=self.name,
                status=DeliveryStatus.SENT,
                message_id=response.get("MessageId"),
                provider_response="accepted_by_ses",
            )
        except Exception as exc:
            raise EmailDeliveryError(
                "Amazon SES delivery failed.",
                provider=self.name,
                retryable=True,
            ) from exc
