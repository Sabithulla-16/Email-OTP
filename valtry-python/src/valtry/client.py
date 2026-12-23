"""High-level Valtry (sync) and AsyncValtry clients."""

from __future__ import annotations

from typing import Mapping, Optional

from valtry.config import OTPPolicy, ValtryConfig
from valtry.core.clock import Clock
from valtry.core.logger import Logger
from valtry.core.manager import AsyncOTPManager, OTPManager
from valtry.hosted.client import (
    DEFAULT_HOSTED_BASE_URL,
    AsyncHostedValtryClient,
    HostedValtryClient,
)
from valtry.models import CleanupResult, SendOTPResult, VerifyOTPResult
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider
from valtry.providers.queue.base import AsyncQueueProvider, QueueProvider
from valtry.providers.storage.base import (
    AsyncAuditStore,
    AsyncOTPStore,
    AsyncRateLimitStore,
    AuditStore,
    OTPStore,
    RateLimitStore,
)
from valtry.templates.renderer import TemplateRenderer


class Valtry:
    """Synchronous Valtry SDK client (Mode A: self-hosted).

    Use `Valtry.hosted(api_key=...)` for Mode B (Valtry Cloud API).
    """

    def __init__(
        self,
        *,
        email_provider: EmailProvider,
        otp_store: OTPStore,
        config: Optional[ValtryConfig] = None,
        rate_limit_store: Optional[RateLimitStore] = None,
        audit_store: Optional[AuditStore] = None,
        queue_provider: Optional[QueueProvider] = None,
        template_renderer: Optional[TemplateRenderer] = None,
        clock: Optional[Clock] = None,
        logger: Optional[Logger] = None,
    ) -> None:
        self._otp_store = otp_store
        self._manager = OTPManager(
            otp_store=otp_store,
            email_provider=email_provider,
            config=config,
            rate_limit_store=rate_limit_store,
            audit_store=audit_store,
            queue_provider=queue_provider,
            template_renderer=template_renderer,
            clock=clock,
            logger=logger,
        )

    @staticmethod
    def hosted(
        api_key: str,
        *,
        base_url: str = DEFAULT_HOSTED_BASE_URL,
        timeout_seconds: float = 15.0,
    ) -> HostedValtryClient:
        """Create a Hosted Valtry Cloud API client (Mode B)."""
        return HostedValtryClient(
            api_key=api_key, base_url=base_url, timeout_seconds=timeout_seconds
        )

    def send_otp(
        self,
        email: str,
        *,
        purpose: str = "email_verification",
        ip_address: Optional[str] = None,
        language: Optional[str] = None,
        subject: Optional[str] = None,
        template_vars: Optional[Mapping[str, object]] = None,
        policy: Optional[OTPPolicy] = None,
    ) -> SendOTPResult:
        return self._manager.send_otp(
            email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
        )

    def resend_otp(
        self,
        email: str,
        *,
        purpose: str = "email_verification",
        ip_address: Optional[str] = None,
        language: Optional[str] = None,
        subject: Optional[str] = None,
        template_vars: Optional[Mapping[str, object]] = None,
        policy: Optional[OTPPolicy] = None,
    ) -> SendOTPResult:
        return self._manager.resend_otp(
            email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
        )

    def verify_otp(
        self,
        email: str,
        code: str,
        *,
        purpose: str = "email_verification",
        ip_address: Optional[str] = None,
        raise_on_error: bool = True,
        policy: Optional[OTPPolicy] = None,
    ) -> VerifyOTPResult:
        return self._manager.verify_otp(
            email,
            code,
            purpose=purpose,
            ip_address=ip_address,
            raise_on_error=raise_on_error,
            policy=policy,
        )

    def cleanup_expired(self, *, retention_days: int = 30) -> CleanupResult:
        return self._manager.cleanup_expired(retention_days=retention_days)

    def close(self) -> None:
        self._otp_store.close()

    def __enter__(self) -> "Valtry":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class AsyncValtry:
    """Asynchronous Valtry SDK client (Mode A: self-hosted).

    Use `AsyncValtry.hosted(api_key=...)` for Mode B (Valtry Cloud API).
    """

    def __init__(
        self,
        *,
        email_provider: AsyncEmailProvider,
        otp_store: AsyncOTPStore,
        config: Optional[ValtryConfig] = None,
        rate_limit_store: Optional[AsyncRateLimitStore] = None,
        audit_store: Optional[AsyncAuditStore] = None,
        queue_provider: Optional[AsyncQueueProvider] = None,
        template_renderer: Optional[TemplateRenderer] = None,
        clock: Optional[Clock] = None,
        logger: Optional[Logger] = None,
    ) -> None:
        self._otp_store = otp_store
        self._manager = AsyncOTPManager(
            otp_store=otp_store,
            email_provider=email_provider,
            config=config,
            rate_limit_store=rate_limit_store,
            audit_store=audit_store,
            queue_provider=queue_provider,
            template_renderer=template_renderer,
            clock=clock,
            logger=logger,
        )

    @staticmethod
    def hosted(
        api_key: str,
        *,
        base_url: str = DEFAULT_HOSTED_BASE_URL,
        timeout_seconds: float = 15.0,
    ) -> AsyncHostedValtryClient:
        """Create an async Hosted Valtry Cloud API client (Mode B)."""
        return AsyncHostedValtryClient(
            api_key=api_key, base_url=base_url, timeout_seconds=timeout_seconds
        )

    async def send_otp(
        self,
        email: str,
        *,
        purpose: str = "email_verification",
        ip_address: Optional[str] = None,
        language: Optional[str] = None,
        subject: Optional[str] = None,
        template_vars: Optional[Mapping[str, object]] = None,
        policy: Optional[OTPPolicy] = None,
    ) -> SendOTPResult:
        return await self._manager.send_otp(
            email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
        )

    async def resend_otp(
        self,
        email: str,
        *,
        purpose: str = "email_verification",
        ip_address: Optional[str] = None,
        language: Optional[str] = None,
        subject: Optional[str] = None,
        template_vars: Optional[Mapping[str, object]] = None,
        policy: Optional[OTPPolicy] = None,
    ) -> SendOTPResult:
        return await self._manager.resend_otp(
            email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
        )

    async def verify_otp(
        self,
        email: str,
        code: str,
        *,
        purpose: str = "email_verification",
        ip_address: Optional[str] = None,
        raise_on_error: bool = True,
        policy: Optional[OTPPolicy] = None,
    ) -> VerifyOTPResult:
        return await self._manager.verify_otp(
            email,
            code,
            purpose=purpose,
            ip_address=ip_address,
            raise_on_error=raise_on_error,
            policy=policy,
        )

    async def cleanup_expired(self, *, retention_days: int = 30) -> CleanupResult:
        return await self._manager.cleanup_expired(retention_days=retention_days)

    async def close(self) -> None:
        await self._otp_store.close()

    async def __aenter__(self) -> "AsyncValtry":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.close()
