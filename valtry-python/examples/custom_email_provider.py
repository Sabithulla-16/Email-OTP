"""Example: Implementing a custom EmailProvider."""

import os

from valtry import DeliveryResult, DeliveryStatus, EmailMessage, Valtry, ValtryConfig
from valtry.providers.email import EmailProvider
from valtry.providers.storage import SQLiteStore


class ConsoleEmailProvider(EmailProvider):
    """Development-only custom email provider."""

    name = "console"

    def send(self, message: EmailMessage) -> DeliveryResult:
        print(f"To: {message.to_email} | Subject: {message.subject}")
        print(message.text_body)
        return DeliveryResult(
            success=True,
            provider=self.name,
            status=DeliveryStatus.SENT,
            message_id="console-1",
        )


if __name__ == "__main__":
    config = ValtryConfig(
        project_id="console-demo",
        secret_key=os.environ.get("VALTRY_SECRET_KEY", "change-me-to-a-long-random-secret"),
    )
    with Valtry(
        email_provider=ConsoleEmailProvider(), otp_store=SQLiteStore(":memory:"), config=config
    ) as client:
        sent = client.send_otp("dev@example.com", purpose="login")
        print("OTP dispatched:", sent.otp_id)
