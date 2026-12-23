"""Email provider interfaces and implementations."""

from valtry.providers.email.azure import AzureEmailProvider
from valtry.providers.email.base import (
    AsyncEmailProvider,
    EmailProvider,
    SyncToAsyncEmailProvider,
)
from valtry.providers.email.mailgun import AsyncMailgunProvider, MailgunProvider
from valtry.providers.email.postmark import AsyncPostmarkProvider, PostmarkProvider
from valtry.providers.email.resend import AsyncResendProvider, ResendProvider
from valtry.providers.email.sendgrid import AsyncSendGridProvider, SendGridProvider
from valtry.providers.email.ses import AmazonSESProvider
from valtry.providers.email.smtp import AsyncSMTPProvider, SMTPConfig, SMTPProvider

__all__ = [
    "AmazonSESProvider",
    "AsyncEmailProvider",
    "AsyncMailgunProvider",
    "AsyncPostmarkProvider",
    "AsyncResendProvider",
    "AsyncSMTPProvider",
    "AsyncSendGridProvider",
    "AzureEmailProvider",
    "EmailProvider",
    "MailgunProvider",
    "PostmarkProvider",
    "ResendProvider",
    "SMTPConfig",
    "SMTPProvider",
    "SendGridProvider",
    "SyncToAsyncEmailProvider",
]
