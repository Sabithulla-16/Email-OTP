"""Core provider-independent OTP engine (sync and async)."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Mapping, Optional

from valtry.config import OTPPolicy, ValtryConfig
from valtry.core.clock import Clock, SystemClock
from valtry.core.generator import OTPGenerator
from valtry.core.logger import Logger, NullLogger
from valtry.core.security import (
    generate_opaque_id,
    hash_identifier,
)
from valtry.core.verifier import OTPVerifier
from valtry.exceptions import (
    ConfigurationError,
    EmailDeliveryError,
    OTPAlreadyUsedError,
    OTPExpiredError,
    OTPInvalidError,
    OTPMaxAttemptsError,
    OTPNotFoundError,
    OTPSupersededError,
    RateLimitError,
    ResendCooldownError,
    ResendLimitExceededError,
    UnsupportedCapabilityError,
)
from valtry.models import (
    AuditEvent,
    CleanupResult,
    DeliveryStatus,
    EmailMessage,
    OTPRecord,
    OTPStatus,
    SendOTPResult,
    VerificationFailureReason,
    VerifyOTPResult,
)
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider
from valtry.providers.queue.base import (
    AsyncDirectDeliveryQueue,
    AsyncQueueProvider,
    DirectDeliveryQueue,
    QueueProvider,
)
from valtry.providers.storage.base import (
    AsyncAuditStore,
    AsyncOTPStore,
    AsyncRateLimitStore,
    AuditStore,
    OTPStore,
    RateLimitStore,
)
from valtry.templates.renderer import TemplateRenderer
from valtry.utils.validation import (
    normalize_email,
    normalize_otp_code,
    normalize_purpose,
)


def _require_secret_key(secret_key: Optional[str]) -> str:
    if not secret_key or not secret_key.strip():
        raise ConfigurationError(
            "secret_key is required for self-hosted Valtry instances. "
            "Set a persistent key in ValtryConfig(secret_key=...)."
        )
    return secret_key


def _validate_atomic_capability(otp_store: Any, require_atomic: bool) -> None:
    if require_atomic and not otp_store.capabilities.atomic_verify:
        raise UnsupportedCapabilityError(
            "The configured SQL OTPStore does not support atomic verification "
            "(capabilities.atomic_verify must be True for production use)."
        )


def _raise_for_failure(
    reason: Optional[VerificationFailureReason],
    attempts_remaining: int,
    *,
    enumeration_safe: bool,
) -> None:
    if enumeration_safe:
        raise OTPInvalidError(
            "Invalid or expired verification code.",
            safe_message="Invalid or expired verification code.",
        )
    if reason == VerificationFailureReason.EXPIRED:
        raise OTPExpiredError()
    if reason == VerificationFailureReason.ALREADY_USED:
        raise OTPAlreadyUsedError()
    if reason == VerificationFailureReason.MAX_ATTEMPTS:
        raise OTPMaxAttemptsError()
    if reason == VerificationFailureReason.SUPERSEDED:
        raise OTPSupersededError()
    if reason == VerificationFailureReason.NOT_FOUND:
        raise OTPNotFoundError()
    raise OTPInvalidError(
        "Invalid verification code.", attempts_remaining=attempts_remaining
    )


class OTPManager:
    """Synchronous, provider-independent OTP lifecycle engine."""

    def __init__(
        self,
        *,
        otp_store: OTPStore,
        email_provider: EmailProvider,
        config: Optional[ValtryConfig] = None,
        rate_limit_store: Optional[RateLimitStore] = None,
        audit_store: Optional[AuditStore] = None,
        queue_provider: Optional[QueueProvider] = None,
        template_renderer: Optional[TemplateRenderer] = None,
        clock: Optional[Clock] = None,
        logger: Optional[Logger] = None,
    ) -> None:
        self.config = config or ValtryConfig()
        _validate_atomic_capability(otp_store, self.config.require_atomic_storage)

        self._otp_store = otp_store
        self._email_provider = email_provider
        self._rate_limit_store = rate_limit_store or (
            otp_store if isinstance(otp_store, RateLimitStore) else None
        )
        self._audit_store = audit_store or (
            otp_store if isinstance(otp_store, AuditStore) else None
        )
        self._queue = queue_provider or DirectDeliveryQueue()
        self._clock = clock or SystemClock()
        self._logger = logger or NullLogger()
        self._secret_key = _require_secret_key(self.config.secret_key)
        self._generator = OTPGenerator(self.config.otp_policy)
        self._verifier = OTPVerifier(self._secret_key)
        self._renderer = template_renderer or TemplateRenderer(self.config.email_config)

    def _audit(
        self,
        action: str,
        *,
        target_id: Optional[str] = None,
        ip_hash: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> None:
        if not self.config.enable_audit_log or self._audit_store is None:
            return
        try:
            self._audit_store.record_event(
                AuditEvent(
                    id=generate_opaque_id(12),
                    project_id=self.config.project_id,
                    actor_type="system",
                    actor_id=self.config.project_id,
                    action=action,
                    target_type="otp",
                    target_id=target_id,
                    ip_hash=ip_hash,
                    metadata=dict(metadata or {}),
                    created_at=self._clock.now(),
                )
            )
        except Exception:
            self._logger.warning("audit_write_failed", action=action)

    def _enforce_rate_limit(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> None:
        if not self.config.rate_limit_policy.enabled or self._rate_limit_store is None:
            return
        res = self._rate_limit_store.check_and_record(
            bucket=bucket,
            key_hash=key_hash,
            limit=limit,
            window_seconds=window_seconds,
            now=now,
        )
        if not res.allowed:
            self._audit("rate_limit_exceeded", metadata={"bucket": bucket})
            raise RateLimitError(
                retry_after_seconds=res.retry_after_seconds,
                bucket=bucket,
            )

    def _check_send_limits(
        self,
        *,
        email_hash: str,
        ip_hash: Optional[str],
        now: datetime,
        is_resend: bool = False,
    ) -> None:
        rl = self.config.rate_limit_policy
        project = self.config.project_id
        self._enforce_rate_limit(
            bucket=f"project:{project}:send:day",
            key_hash=project,
            limit=rl.project_per_day,
            window_seconds=86400,
            now=now,
        )
        if is_resend:
            self._enforce_rate_limit(
                bucket=f"project:{project}:resend:email:hour",
                key_hash=email_hash,
                limit=rl.resend_email_per_hour,
                window_seconds=3600,
                now=now,
            )
        self._enforce_rate_limit(
            bucket=f"project:{project}:send:email:hour",
            key_hash=email_hash,
            limit=rl.email_per_hour,
            window_seconds=3600,
            now=now,
        )
        self._enforce_rate_limit(
            bucket=f"project:{project}:send:email:day",
            key_hash=email_hash,
            limit=rl.email_per_day,
            window_seconds=86400,
            now=now,
        )
        if ip_hash:
            self._enforce_rate_limit(
                bucket=f"project:{project}:send:ip:min",
                key_hash=ip_hash,
                limit=rl.ip_per_minute,
                window_seconds=60,
                now=now,
            )
            self._enforce_rate_limit(
                bucket=f"project:{project}:send:ip:hour",
                key_hash=ip_hash,
                limit=rl.ip_per_hour,
                window_seconds=3600,
                now=now,
            )
            self._enforce_rate_limit(
                bucket=f"project:{project}:send:ip:day",
                key_hash=ip_hash,
                limit=rl.ip_per_day,
                window_seconds=86400,
                now=now,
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
        """Generate, hash, persist, and deliver a new OTP."""
        return self._issue_otp(
            email=email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
            is_resend=False,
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
        """Resend an OTP enforcing cooldown, max resends, and superseding previous codes."""
        return self._issue_otp(
            email=email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
            is_resend=True,
        )

    def _issue_otp(
        self,
        *,
        email: str,
        purpose: str,
        ip_address: Optional[str],
        language: Optional[str],
        subject: Optional[str],
        template_vars: Optional[Mapping[str, object]],
        policy: Optional[OTPPolicy],
        is_resend: bool,
    ) -> SendOTPResult:
        clean_email = normalize_email(email)
        clean_purpose = normalize_purpose(purpose)
        active_policy = policy or self.config.get_policy(clean_purpose)
        now = self._clock.now()
        email_hash = hash_identifier(self._secret_key, "email", clean_email)
        ip_hash = hash_identifier(self._secret_key, "ip", ip_address) if ip_address else None

        existing = self._otp_store.get_latest_active_otp(
            project_id=self.config.project_id,
            email_hash=email_hash,
            purpose=clean_purpose,
        )

        generation = 1
        resend_count = 0
        max_lifetime_at = now + timedelta(seconds=active_policy.max_lifetime_seconds)

        if existing is not None:
            is_still_active = now < min(existing.expires_at, existing.max_lifetime_at)
            if is_still_active:
                if active_policy.resend_cooldown_seconds > 0:
                    cooldown_until = existing.last_sent_at + timedelta(
                        seconds=active_policy.resend_cooldown_seconds
                    )
                    if now < cooldown_until:
                        wait_seconds = max(1, int((cooldown_until - now).total_seconds() + 0.999))
                        raise ResendCooldownError(wait_seconds)
                if existing.resend_count >= active_policy.max_resends:
                    raise ResendLimitExceededError()
                resend_count = existing.resend_count + 1
            elif is_resend:
                if existing.resend_count >= active_policy.max_resends:
                    raise ResendLimitExceededError()
                resend_count = existing.resend_count + 1
            generation = existing.generation + 1

        self._check_send_limits(
            email_hash=email_hash,
            ip_hash=ip_hash,
            now=now,
            is_resend=is_resend,
        )

        otp_id = generate_opaque_id(16)
        code = self._generator.generate(active_policy)
        otp_hash = self._verifier.compute_hash(
            project_id=self.config.project_id,
            otp_id=otp_id,
            generation=generation,
            code=code,
            case_sensitive=active_policy.case_sensitive,
        )
        expires_at = min(now + timedelta(seconds=active_policy.ttl_seconds), max_lifetime_at)

        record = OTPRecord(
            id=otp_id,
            project_id=self.config.project_id,
            email_hash=email_hash,
            purpose=clean_purpose,
            otp_hash=otp_hash,
            otp_length=active_policy.length,
            generation=generation,
            attempts=0,
            max_attempts=active_policy.max_attempts,
            resend_count=resend_count,
            max_resends=active_policy.max_resends,
            status=OTPStatus.PENDING,
            requester_ip_hash=ip_hash,
            expires_at=expires_at,
            max_lifetime_at=max_lifetime_at,
            last_sent_at=now,
            created_at=now,
            updated_at=now,
        )

        self._otp_store.save_otp(
            record, invalidate_previous=active_policy.invalidate_previous
        )

        rendered = self._renderer.render(
            code=code,
            purpose=clean_purpose,
            expires_seconds=active_policy.ttl_seconds,
            language=language,
            subject_override=subject,
            variables=template_vars,
        )
        message = EmailMessage(
            to_email=clean_email,
            from_email=self.config.email_config.from_email,
            from_name=self.config.email_config.from_name,
            reply_to=self.config.email_config.reply_to,
            subject=rendered.subject,
            text_body=rendered.text_body,
            html_body=rendered.html_body,
            metadata={"otp_id": otp_id, "purpose": clean_purpose, "generation": generation},
        )

        try:
            delivery = self._queue.enqueue(
                message,
                provider=self._email_provider,
                retry_policy=self.config.retry_policy,
            )
            if not delivery.success:
                raise EmailDeliveryError(
                    delivery.error or "Email provider reported delivery failure.",
                    provider=delivery.provider,
                )
        except Exception:
            # Do not leave an undelivered OTP active in SQL.
            self._otp_store.invalidate_previous(
                project_id=self.config.project_id,
                email_hash=email_hash,
                purpose=clean_purpose,
                now=self._clock.now(),
            )
            self._audit(
                "otp_delivery_failed",
                target_id=otp_id,
                ip_hash=ip_hash,
                metadata={"purpose": clean_purpose, "provider": self._email_provider.name},
            )
            self._logger.error(
                "otp_delivery_failed",
                otp_id=otp_id,
                purpose=clean_purpose,
                provider=self._email_provider.name,
            )
            raise

        self._audit(
            "otp_resent" if is_resend else "otp_sent",
            target_id=otp_id,
            ip_hash=ip_hash,
            metadata={
                "purpose": clean_purpose,
                "generation": generation,
                "delivery_status": delivery.status.value,
                "provider": delivery.provider,
            },
        )
        self._logger.info(
            "otp_resent" if is_resend else "otp_sent",
            otp_id=otp_id,
            purpose=clean_purpose,
            generation=generation,
            delivery_status=delivery.status.value,
        )

        resend_available_at = now + timedelta(seconds=active_policy.resend_cooldown_seconds)
        return SendOTPResult(
            success=True,
            otp_id=otp_id,
            purpose=clean_purpose,
            expires_at=expires_at,
            resend_available_at=resend_available_at,
            delivery_status=delivery.status,
            generation=generation,
            resend_count=resend_count,
            message_id=delivery.message_id,
            message=(
                "Verification code queued for delivery."
                if delivery.status == DeliveryStatus.QUEUED
                else "Verification code sent."
            ),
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
        """Atomically verify and consume an OTP code."""
        clean_email = normalize_email(email)
        clean_purpose = normalize_purpose(purpose)
        active_policy = policy or self.config.get_policy(clean_purpose)
        clean_code = normalize_otp_code(code, case_sensitive=active_policy.case_sensitive)
        now = self._clock.now()
        email_hash = hash_identifier(self._secret_key, "email", clean_email)
        ip_hash = hash_identifier(self._secret_key, "ip", ip_address) if ip_address else None

        self._enforce_rate_limit(
            bucket=f"project:{self.config.project_id}:verify:email:hour",
            key_hash=email_hash,
            limit=self.config.rate_limit_policy.verify_email_per_hour,
            window_seconds=3600,
            now=now,
        )

        def _candidate_hash(record: OTPRecord) -> str:
            return self._verifier.compute_hash(
                project_id=record.project_id,
                otp_id=record.id,
                generation=record.generation,
                code=clean_code,
                case_sensitive=active_policy.case_sensitive,
            )

        outcome = self._otp_store.atomic_verify_and_consume(
            project_id=self.config.project_id,
            email_hash=email_hash,
            purpose=clean_purpose,
            candidate_hash_fn=_candidate_hash,
            now=now,
        )

        if outcome.verified:
            self._audit(
                "otp_verified",
                target_id=outcome.otp_id,
                ip_hash=ip_hash,
                metadata={"purpose": clean_purpose, "generation": outcome.generation},
            )
            self._logger.info("otp_verified", otp_id=outcome.otp_id, purpose=clean_purpose)
            return VerifyOTPResult(
                verified=True,
                purpose=clean_purpose,
                otp_id=outcome.otp_id,
                verified_at=now,
            )

        self._audit(
            "otp_verify_failed",
            target_id=outcome.otp_id,
            ip_hash=ip_hash,
            metadata={
                "purpose": clean_purpose,
                "reason": outcome.reason.value if outcome.reason else None,
            },
        )
        if raise_on_error:
            _raise_for_failure(
                outcome.reason,
                outcome.attempts_remaining,
                enumeration_safe=self.config.enumeration_safe_errors,
            )
        return VerifyOTPResult(
            verified=False,
            purpose=clean_purpose,
            otp_id=outcome.otp_id,
            reason=outcome.reason,
            attempts_remaining=outcome.attempts_remaining,
        )

    def cleanup_expired(self, *, retention_days: int = 30) -> CleanupResult:
        """Mark expired OTPs and purge old records."""
        return self._otp_store.cleanup_expired(
            now=self._clock.now(), retention_days=retention_days
        )


class AsyncOTPManager:
    """Asynchronous, provider-independent OTP lifecycle engine."""

    def __init__(
        self,
        *,
        otp_store: AsyncOTPStore,
        email_provider: AsyncEmailProvider,
        config: Optional[ValtryConfig] = None,
        rate_limit_store: Optional[AsyncRateLimitStore] = None,
        audit_store: Optional[AsyncAuditStore] = None,
        queue_provider: Optional[AsyncQueueProvider] = None,
        template_renderer: Optional[TemplateRenderer] = None,
        clock: Optional[Clock] = None,
        logger: Optional[Logger] = None,
    ) -> None:
        self.config = config or ValtryConfig()
        _validate_atomic_capability(otp_store, self.config.require_atomic_storage)

        self._otp_store = otp_store
        self._email_provider = email_provider
        self._rate_limit_store = rate_limit_store or (
            otp_store if isinstance(otp_store, AsyncRateLimitStore) else None
        )
        self._audit_store = audit_store or (
            otp_store if isinstance(otp_store, AsyncAuditStore) else None
        )
        self._queue = queue_provider or AsyncDirectDeliveryQueue()
        self._clock = clock or SystemClock()
        self._logger = logger or NullLogger()
        self._secret_key = _require_secret_key(self.config.secret_key)
        self._generator = OTPGenerator(self.config.otp_policy)
        self._verifier = OTPVerifier(self._secret_key)
        self._renderer = template_renderer or TemplateRenderer(self.config.email_config)

    async def _audit(
        self,
        action: str,
        *,
        target_id: Optional[str] = None,
        ip_hash: Optional[str] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> None:
        if not self.config.enable_audit_log or self._audit_store is None:
            return
        try:
            await self._audit_store.record_event(
                AuditEvent(
                    id=generate_opaque_id(12),
                    project_id=self.config.project_id,
                    actor_type="system",
                    actor_id=self.config.project_id,
                    action=action,
                    target_type="otp",
                    target_id=target_id,
                    ip_hash=ip_hash,
                    metadata=dict(metadata or {}),
                    created_at=self._clock.now(),
                )
            )
        except Exception:
            self._logger.warning("audit_write_failed", action=action)

    async def _enforce_rate_limit(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> None:
        if not self.config.rate_limit_policy.enabled or self._rate_limit_store is None:
            return
        res = await self._rate_limit_store.check_and_record(
            bucket=bucket,
            key_hash=key_hash,
            limit=limit,
            window_seconds=window_seconds,
            now=now,
        )
        if not res.allowed:
            await self._audit("rate_limit_exceeded", metadata={"bucket": bucket})
            raise RateLimitError(retry_after_seconds=res.retry_after_seconds, bucket=bucket)

    async def _check_send_limits(
        self, *, email_hash: str, ip_hash: Optional[str], now: datetime, is_resend: bool
    ) -> None:
        rl = self.config.rate_limit_policy
        project = self.config.project_id
        await self._enforce_rate_limit(
            bucket=f"project:{project}:send:day",
            key_hash=project,
            limit=rl.project_per_day,
            window_seconds=86400,
            now=now,
        )
        if is_resend:
            await self._enforce_rate_limit(
                bucket=f"project:{project}:resend:email:hour",
                key_hash=email_hash,
                limit=rl.resend_email_per_hour,
                window_seconds=3600,
                now=now,
            )
        await self._enforce_rate_limit(
            bucket=f"project:{project}:send:email:hour",
            key_hash=email_hash,
            limit=rl.email_per_hour,
            window_seconds=3600,
            now=now,
        )
        await self._enforce_rate_limit(
            bucket=f"project:{project}:send:email:day",
            key_hash=email_hash,
            limit=rl.email_per_day,
            window_seconds=86400,
            now=now,
        )
        if ip_hash:
            await self._enforce_rate_limit(
                bucket=f"project:{project}:send:ip:min",
                key_hash=ip_hash,
                limit=rl.ip_per_minute,
                window_seconds=60,
                now=now,
            )
            await self._enforce_rate_limit(
                bucket=f"project:{project}:send:ip:hour",
                key_hash=ip_hash,
                limit=rl.ip_per_hour,
                window_seconds=3600,
                now=now,
            )
            await self._enforce_rate_limit(
                bucket=f"project:{project}:send:ip:day",
                key_hash=ip_hash,
                limit=rl.ip_per_day,
                window_seconds=86400,
                now=now,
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
        return await self._issue_otp(
            email=email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
            is_resend=False,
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
        return await self._issue_otp(
            email=email,
            purpose=purpose,
            ip_address=ip_address,
            language=language,
            subject=subject,
            template_vars=template_vars,
            policy=policy,
            is_resend=True,
        )

    async def _issue_otp(
        self,
        *,
        email: str,
        purpose: str,
        ip_address: Optional[str],
        language: Optional[str],
        subject: Optional[str],
        template_vars: Optional[Mapping[str, object]],
        policy: Optional[OTPPolicy],
        is_resend: bool,
    ) -> SendOTPResult:
        clean_email = normalize_email(email)
        clean_purpose = normalize_purpose(purpose)
        active_policy = policy or self.config.get_policy(clean_purpose)
        now = self._clock.now()
        email_hash = hash_identifier(self._secret_key, "email", clean_email)
        ip_hash = hash_identifier(self._secret_key, "ip", ip_address) if ip_address else None

        existing = await self._otp_store.get_latest_active_otp(
            project_id=self.config.project_id,
            email_hash=email_hash,
            purpose=clean_purpose,
        )
        generation = 1
        resend_count = 0
        max_lifetime_at = now + timedelta(seconds=active_policy.max_lifetime_seconds)

        if existing is not None:
            is_still_active = now < min(existing.expires_at, existing.max_lifetime_at)
            if is_still_active:
                if active_policy.resend_cooldown_seconds > 0:
                    cooldown_until = existing.last_sent_at + timedelta(
                        seconds=active_policy.resend_cooldown_seconds
                    )
                    if now < cooldown_until:
                        wait_seconds = max(1, int((cooldown_until - now).total_seconds() + 0.999))
                        raise ResendCooldownError(wait_seconds)
                if existing.resend_count >= active_policy.max_resends:
                    raise ResendLimitExceededError()
                resend_count = existing.resend_count + 1
            elif is_resend:
                if existing.resend_count >= active_policy.max_resends:
                    raise ResendLimitExceededError()
                resend_count = existing.resend_count + 1
            generation = existing.generation + 1

        await self._check_send_limits(
            email_hash=email_hash, ip_hash=ip_hash, now=now, is_resend=is_resend
        )

        otp_id = generate_opaque_id(16)
        code = self._generator.generate(active_policy)
        otp_hash = self._verifier.compute_hash(
            project_id=self.config.project_id,
            otp_id=otp_id,
            generation=generation,
            code=code,
            case_sensitive=active_policy.case_sensitive,
        )
        expires_at = min(now + timedelta(seconds=active_policy.ttl_seconds), max_lifetime_at)

        record = OTPRecord(
            id=otp_id,
            project_id=self.config.project_id,
            email_hash=email_hash,
            purpose=clean_purpose,
            otp_hash=otp_hash,
            otp_length=active_policy.length,
            generation=generation,
            attempts=0,
            max_attempts=active_policy.max_attempts,
            resend_count=resend_count,
            max_resends=active_policy.max_resends,
            status=OTPStatus.PENDING,
            requester_ip_hash=ip_hash,
            expires_at=expires_at,
            max_lifetime_at=max_lifetime_at,
            last_sent_at=now,
            created_at=now,
            updated_at=now,
        )
        await self._otp_store.save_otp(
            record, invalidate_previous=active_policy.invalidate_previous
        )

        rendered = self._renderer.render(
            code=code,
            purpose=clean_purpose,
            expires_seconds=active_policy.ttl_seconds,
            language=language,
            subject_override=subject,
            variables=template_vars,
        )
        message = EmailMessage(
            to_email=clean_email,
            from_email=self.config.email_config.from_email,
            from_name=self.config.email_config.from_name,
            reply_to=self.config.email_config.reply_to,
            subject=rendered.subject,
            text_body=rendered.text_body,
            html_body=rendered.html_body,
            metadata={"otp_id": otp_id, "purpose": clean_purpose, "generation": generation},
        )

        try:
            delivery = await self._queue.enqueue(
                message,
                provider=self._email_provider,
                retry_policy=self.config.retry_policy,
            )
            if not delivery.success:
                raise EmailDeliveryError(
                    delivery.error or "Email provider reported delivery failure.",
                    provider=delivery.provider,
                )
        except Exception:
            await self._otp_store.invalidate_previous(
                project_id=self.config.project_id,
                email_hash=email_hash,
                purpose=clean_purpose,
                now=self._clock.now(),
            )
            await self._audit(
                "otp_delivery_failed",
                target_id=otp_id,
                ip_hash=ip_hash,
                metadata={"purpose": clean_purpose, "provider": self._email_provider.name},
            )
            raise

        await self._audit(
            "otp_resent" if is_resend else "otp_sent",
            target_id=otp_id,
            ip_hash=ip_hash,
            metadata={
                "purpose": clean_purpose,
                "generation": generation,
                "delivery_status": delivery.status.value,
                "provider": delivery.provider,
            },
        )
        return SendOTPResult(
            success=True,
            otp_id=otp_id,
            purpose=clean_purpose,
            expires_at=expires_at,
            resend_available_at=now + timedelta(seconds=active_policy.resend_cooldown_seconds),
            delivery_status=delivery.status,
            generation=generation,
            resend_count=resend_count,
            message_id=delivery.message_id,
            message=(
                "Verification code queued for delivery."
                if delivery.status == DeliveryStatus.QUEUED
                else "Verification code sent."
            ),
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
        clean_email = normalize_email(email)
        clean_purpose = normalize_purpose(purpose)
        active_policy = policy or self.config.get_policy(clean_purpose)
        clean_code = normalize_otp_code(code, case_sensitive=active_policy.case_sensitive)
        now = self._clock.now()
        email_hash = hash_identifier(self._secret_key, "email", clean_email)
        ip_hash = hash_identifier(self._secret_key, "ip", ip_address) if ip_address else None

        await self._enforce_rate_limit(
            bucket=f"project:{self.config.project_id}:verify:email:hour",
            key_hash=email_hash,
            limit=self.config.rate_limit_policy.verify_email_per_hour,
            window_seconds=3600,
            now=now,
        )

        def _candidate_hash(record: OTPRecord) -> str:
            return self._verifier.compute_hash(
                project_id=record.project_id,
                otp_id=record.id,
                generation=record.generation,
                code=clean_code,
                case_sensitive=active_policy.case_sensitive,
            )

        outcome = await self._otp_store.atomic_verify_and_consume(
            project_id=self.config.project_id,
            email_hash=email_hash,
            purpose=clean_purpose,
            candidate_hash_fn=_candidate_hash,
            now=now,
        )

        if outcome.verified:
            await self._audit(
                "otp_verified",
                target_id=outcome.otp_id,
                ip_hash=ip_hash,
                metadata={"purpose": clean_purpose, "generation": outcome.generation},
            )
            return VerifyOTPResult(
                verified=True,
                purpose=clean_purpose,
                otp_id=outcome.otp_id,
                verified_at=now,
            )

        await self._audit(
            "otp_verify_failed",
            target_id=outcome.otp_id,
            ip_hash=ip_hash,
            metadata={
                "purpose": clean_purpose,
                "reason": outcome.reason.value if outcome.reason else None,
            },
        )
        if raise_on_error:
            _raise_for_failure(
                outcome.reason,
                outcome.attempts_remaining,
                enumeration_safe=self.config.enumeration_safe_errors,
            )
        return VerifyOTPResult(
            verified=False,
            purpose=clean_purpose,
            otp_id=outcome.otp_id,
            reason=outcome.reason,
            attempts_remaining=outcome.attempts_remaining,
        )

    async def cleanup_expired(self, *, retention_days: int = 30) -> CleanupResult:
        return await self._otp_store.cleanup_expired(
            now=self._clock.now(), retention_days=retention_days
        )
