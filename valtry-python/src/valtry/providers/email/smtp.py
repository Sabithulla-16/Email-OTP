"""Generic standards-compatible SMTP email provider (zero external dependencies)."""

from __future__ import annotations

import asyncio
import smtplib
import socket
import ssl
from dataclasses import dataclass
from email.message import EmailMessage as MimeEmailMessage
from email.utils import formataddr, make_msgid
from typing import Optional

from valtry.exceptions import (
    ConfigurationError,
    EmailAuthenticationError,
    EmailDeliveryError,
    EmailTimeoutError,
)
from valtry.models import DeliveryResult, DeliveryStatus, EmailMessage
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider


@dataclass(frozen=True)
class SMTPConfig:
    """Configuration for any standards-compatible SMTP server."""

    host: str
    port: int = 587
    username: Optional[str] = None
    password: Optional[str] = None
    use_tls: bool = True
    use_ssl: bool = False
    from_email: Optional[str] = None
    from_name: Optional[str] = None
    connect_timeout_seconds: float = 10.0
    send_timeout_seconds: float = 15.0
    verify_ssl: bool = True

    def __post_init__(self) -> None:
        if not self.host or not self.host.strip():
            raise ConfigurationError("SMTP host must be a non-empty string.")
        if not (1 <= self.port <= 65535):
            raise ConfigurationError("SMTP port must be between 1 and 65535.")
        if self.use_tls and self.use_ssl:
            raise ConfigurationError("use_tls (STARTTLS) and use_ssl (SMTPS) are mutually exclusive.")
        if self.connect_timeout_seconds <= 0 or self.send_timeout_seconds <= 0:
            raise ConfigurationError("SMTP timeouts must be > 0.")

    def __repr__(self) -> str:
        return (
            f"SMTPConfig(host={self.host!r}, port={self.port}, "
            f"username={self.username!r}, password=<redacted>, "
            f"use_tls={self.use_tls}, use_ssl={self.use_ssl})"
        )


def _build_mime_message(message: EmailMessage, default_from_email: Optional[str], default_from_name: Optional[str]) -> tuple[MimeEmailMessage, str]:
    from_email = message.from_email or default_from_email
    if not from_email:
        raise ConfigurationError("Sender email address (from_email) is required.")
    from_name = message.from_name or default_from_name
    msg = MimeEmailMessage()
    msg["From"] = formataddr((from_name, from_email)) if from_name else from_email
    msg["To"] = message.to_email
    msg["Subject"] = message.subject
    if message.reply_to:
        msg["Reply-To"] = message.reply_to
    msg_id = make_msgid()
    msg["Message-ID"] = msg_id
    for k, v in message.headers.items():
        if k.lower() not in {"from", "to", "subject", "reply-to", "message-id"}:
            msg[k] = v
    msg.set_content(message.text_body)
    if message.html_body:
        msg.add_alternative(message.html_body, subtype="html")
    return msg, msg_id


class SMTPProvider(EmailProvider):
    """Universal SMTP email provider supporting STARTTLS, SSL, auth, and timeouts."""

    name = "smtp"

    def __init__(self, config: SMTPConfig) -> None:
        self.config = config

    def _create_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context()
        if not self.config.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def send(self, message: EmailMessage) -> DeliveryResult:
        mime_msg, msg_id = _build_mime_message(
            message, self.config.from_email, self.config.from_name
        )
        cfg = self.config
        ssl_ctx = self._create_ssl_context() if (cfg.use_ssl or cfg.use_tls) else None

        try:
            if cfg.use_ssl:
                server: smtplib.SMTP = smtplib.SMTP_SSL(
                    cfg.host,
                    cfg.port,
                    timeout=cfg.connect_timeout_seconds,
                    context=ssl_ctx,
                )
            else:
                server = smtplib.SMTP(
                    cfg.host,
                    cfg.port,
                    timeout=cfg.connect_timeout_seconds,
                )

            with server:
                if server.sock is not None:
                    server.sock.settimeout(cfg.send_timeout_seconds)
                if cfg.use_tls:
                    server.ehlo()
                    server.starttls(context=ssl_ctx)
                    server.ehlo()
                if cfg.username and cfg.password is not None:
                    server.login(cfg.username, cfg.password)
                refused = server.send_message(mime_msg)
                if refused:
                    raise EmailDeliveryError(
                        "SMTP server refused recipient.",
                        provider=self.name,
                        retryable=False,
                    )

            return DeliveryResult(
                success=True,
                provider=self.name,
                status=DeliveryStatus.SENT,
                message_id=msg_id,
                provider_response="accepted_by_smtp",
            )
        except smtplib.SMTPAuthenticationError as exc:
            raise EmailAuthenticationError(
                "SMTP authentication failed.", provider=self.name
            ) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise EmailTimeoutError(
                "SMTP operation timed out.", provider=self.name
            ) from exc
        except smtplib.SMTPResponseException as exc:
            retryable = 400 <= exc.smtp_code < 500
            raise EmailDeliveryError(
                f"SMTP error ({exc.smtp_code}).",
                provider=self.name,
                retryable=retryable,
            ) from exc
        except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected, OSError) as exc:
            raise EmailDeliveryError(
                "SMTP connection failed.",
                provider=self.name,
                retryable=True,
            ) from exc


class AsyncSMTPProvider(AsyncEmailProvider):
    """Non-blocking async wrapper around SMTPProvider using asyncio.to_thread."""

    name = "smtp"

    def __init__(self, config: SMTPConfig) -> None:
        self._sync = SMTPProvider(config)
        self.config = config

    async def send(self, message: EmailMessage) -> DeliveryResult:
        return await asyncio.to_thread(self._sync.send, message)
