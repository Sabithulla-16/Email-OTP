"""Standardized immutable data models and enums for Valtry."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, Optional


class OTPPurpose(str, Enum):
    """Built-in verification purposes (arbitrary custom strings are also accepted)."""

    REGISTRATION = "registration"
    LOGIN = "login"
    PASSWORD_RESET = "password_reset"
    EMAIL_VERIFICATION = "email_verification"
    TRANSACTION_VERIFICATION = "transaction_verification"


class OTPStatus(str, Enum):
    """Lifecycle states of an OTP record."""

    PENDING = "pending"
    VERIFIED = "verified"
    EXPIRED = "expired"
    EXHAUSTED = "exhausted"
    SUPERSEDED = "superseded"


class OTPCharset(str, Enum):
    """Supported OTP character set presets."""

    NUMERIC = "numeric"
    ALPHANUMERIC = "alphanumeric"
    ALPHANUMERIC_UPPER = "alphanumeric_upper"
    CUSTOM = "custom"


class DeliveryStatus(str, Enum):
    """Result status for email delivery attempts."""

    SENT = "sent"
    QUEUED = "queued"
    FAILED = "failed"


class VerificationFailureReason(str, Enum):
    """Machine-readable reason for failed verification."""

    NOT_FOUND = "not_found"
    INVALID_CODE = "invalid_code"
    EXPIRED = "expired"
    ALREADY_USED = "already_used"
    MAX_ATTEMPTS = "max_attempts"
    SUPERSEDED = "superseded"


@dataclass(frozen=True)
class OTPRecord:
    """Persisted OTP record (never stores plaintext OTP)."""

    id: str
    project_id: str
    email_hash: str
    purpose: str
    otp_hash: str
    otp_length: int
    generation: int
    attempts: int
    max_attempts: int
    resend_count: int
    max_resends: int
    status: OTPStatus
    expires_at: datetime
    max_lifetime_at: datetime
    last_sent_at: datetime
    created_at: datetime
    updated_at: datetime
    requester_ip_hash: Optional[str] = None
    verified_at: Optional[datetime] = None


@dataclass(frozen=True)
class VerificationOutcome:
    """Atomic verification result returned by SQL storage adapters."""

    verified: bool
    status: OTPStatus
    reason: Optional[VerificationFailureReason] = None
    attempts: int = 0
    max_attempts: int = 0
    otp_id: Optional[str] = None
    generation: Optional[int] = None

    @property
    def attempts_remaining(self) -> int:
        return max(0, self.max_attempts - self.attempts)


@dataclass(frozen=True)
class EmailMessage:
    """Standardized email message passed to EmailProvider implementations."""

    to_email: str
    from_email: str
    subject: str
    text_body: str
    html_body: str
    from_name: Optional[str] = None
    reply_to: Optional[str] = None
    headers: Dict[str, str] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        # Never expose email body contents (which may contain an OTP) in repr/logs.
        return (
            f"EmailMessage(to_email={self.to_email!r}, from_email={self.from_email!r}, "
            f"subject={self.subject!r}, body=<redacted>)"
        )


@dataclass(frozen=True)
class DeliveryResult:
    """Standardized result returned by EmailProvider implementations."""

    success: bool
    provider: str
    status: DeliveryStatus
    message_id: Optional[str] = None
    provider_response: Optional[str] = None
    error: Optional[str] = None


@dataclass(frozen=True)
class SendOTPResult:
    """Result returned by Valtry.send_otp() / resend_otp()."""

    success: bool
    otp_id: str
    purpose: str
    expires_at: datetime
    resend_available_at: datetime
    delivery_status: DeliveryStatus
    generation: int = 1
    resend_count: int = 0
    message_id: Optional[str] = None
    message: str = "Verification code sent."


@dataclass(frozen=True)
class VerifyOTPResult:
    """Result returned by Valtry.verify_otp()."""

    verified: bool
    purpose: str
    otp_id: Optional[str] = None
    verified_at: Optional[datetime] = None
    reason: Optional[VerificationFailureReason] = None
    attempts_remaining: Optional[int] = None


@dataclass(frozen=True)
class RateLimitResult:
    """Result of a persistent SQL rate-limit check."""

    allowed: bool
    bucket: str
    current_count: int
    limit: int
    retry_after_seconds: Optional[int] = None


@dataclass(frozen=True)
class AuditEvent:
    """Structured security/lifecycle audit event (never contains plaintext OTPs or credentials)."""

    id: str
    project_id: str
    action: str
    actor_type: str
    actor_id: str
    created_at: datetime
    target_type: Optional[str] = None
    target_id: Optional[str] = None
    ip_hash: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProjectConfig:
    """Project-level configuration persisted in SQL ProjectStore (no plaintext secrets)."""

    id: str
    name: str
    status: str = "active"
    settings: Dict[str, Any] = field(default_factory=dict)
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


@dataclass(frozen=True)
class StorageCapabilities:
    """Declared capabilities of a SQL storage adapter."""

    atomic_verify: bool
    transactional_rate_limit: bool
    dialect: str = "generic_sql"
    supports_row_locking: bool = False
    supports_async: bool = False


@dataclass(frozen=True)
class CleanupResult:
    """Summary returned by cleanup_expired()."""

    expired_otps_marked: int = 0
    old_otps_deleted: int = 0
    rate_limit_events_deleted: int = 0
    audit_events_deleted: int = 0


@dataclass(frozen=True)
class UsageInfo:
    """Usage summary returned by the Hosted Valtry API client."""

    project_id: str
    period: str
    sent_count: int
    verified_count: int
    limit: Optional[int] = None
    remaining: Optional[int] = None
