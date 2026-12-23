"""Configuration dataclasses with strict validation and safe defaults."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Optional

from valtry.exceptions import ConfigurationError
from valtry.models import OTPCharset


@dataclass(frozen=True)
class OTPPolicy:
    """Configurable OTP generation, expiration, attempt, and resend policy."""

    length: int = 6
    charset: OTPCharset = OTPCharset.NUMERIC
    custom_charset: Optional[str] = None
    ttl_seconds: int = 300
    max_lifetime_seconds: int = 900
    max_attempts: int = 5
    resend_cooldown_seconds: int = 60
    max_resends: int = 3
    invalidate_previous: bool = True
    case_sensitive: bool = False

    def __post_init__(self) -> None:
        if not (4 <= self.length <= 16):
            raise ConfigurationError("OTP length must be between 4 and 16.")
        if self.charset == OTPCharset.CUSTOM:
            if not self.custom_charset or len(set(self.custom_charset)) < 2:
                raise ConfigurationError("custom_charset must contain at least 2 unique characters.")
        if self.ttl_seconds < 30:
            raise ConfigurationError("ttl_seconds must be at least 30.")
        if self.max_lifetime_seconds < self.ttl_seconds:
            raise ConfigurationError("max_lifetime_seconds must be >= ttl_seconds.")
        if not (1 <= self.max_attempts <= 20):
            raise ConfigurationError("max_attempts must be between 1 and 20.")
        if self.resend_cooldown_seconds < 0:
            raise ConfigurationError("resend_cooldown_seconds must be >= 0.")
        if self.max_resends < 0:
            raise ConfigurationError("max_resends must be >= 0.")


@dataclass(frozen=True)
class RateLimitPolicy:
    """Persistent SQL rate-limit thresholds."""

    email_per_hour: int = 5
    email_per_day: int = 15
    ip_per_minute: int = 10
    ip_per_hour: int = 60
    ip_per_day: int = 300
    project_per_day: int = 10_000
    verify_email_per_hour: int = 20
    resend_email_per_hour: int = 5
    enabled: bool = True

    def __post_init__(self) -> None:
        for field_name in (
            "email_per_hour",
            "email_per_day",
            "ip_per_minute",
            "ip_per_hour",
            "ip_per_day",
            "project_per_day",
            "verify_email_per_hour",
            "resend_email_per_hour",
        ):
            if getattr(self, field_name) < 1:
                raise ConfigurationError(f"{field_name} must be >= 1.")


@dataclass(frozen=True)
class RetryPolicy:
    """Retry policy for transient email provider errors."""

    max_retries: int = 2
    base_delay_seconds: float = 0.5
    max_delay_seconds: float = 10.0
    backoff_multiplier: float = 2.0

    def __post_init__(self) -> None:
        if self.max_retries < 0:
            raise ConfigurationError("max_retries must be >= 0.")
        if self.base_delay_seconds < 0 or self.max_delay_seconds < self.base_delay_seconds:
            raise ConfigurationError("Invalid retry delay bounds.")
        if self.backoff_multiplier < 1.0:
            raise ConfigurationError("backoff_multiplier must be >= 1.0.")


@dataclass(frozen=True)
class PoolConfig:
    """SQL connection pool and timeout settings."""

    pool_size: int = 5
    max_overflow: int = 10
    pool_timeout_seconds: float = 30.0
    pool_recycle_seconds: int = 1800
    pool_pre_ping: bool = True
    connect_timeout_seconds: float = 10.0

    def __post_init__(self) -> None:
        if self.pool_size < 1:
            raise ConfigurationError("pool_size must be >= 1.")
        if self.max_overflow < 0:
            raise ConfigurationError("max_overflow must be >= 0.")
        if self.pool_timeout_seconds <= 0:
            raise ConfigurationError("pool_timeout_seconds must be > 0.")


@dataclass(frozen=True)
class EmailConfig:
    """Email identity and branding settings."""

    from_email: str = "no-reply@example.com"
    from_name: str = "Valtry"
    app_name: str = "Valtry"
    reply_to: Optional[str] = None
    default_language: str = "en"
    subject_templates: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ValtryConfig:
    """Top-level configuration for a self-hosted Valtry instance."""

    project_id: str = "default"
    secret_key: Optional[str] = None
    otp_policy: OTPPolicy = field(default_factory=OTPPolicy)
    purpose_policies: Dict[str, OTPPolicy] = field(default_factory=dict)
    rate_limit_policy: RateLimitPolicy = field(default_factory=RateLimitPolicy)
    retry_policy: RetryPolicy = field(default_factory=RetryPolicy)
    email_config: EmailConfig = field(default_factory=EmailConfig)
    enumeration_safe_errors: bool = False
    enable_audit_log: bool = True
    require_atomic_storage: bool = True

    def get_policy(self, purpose: str) -> OTPPolicy:
        """Return purpose-specific OTPPolicy if configured, otherwise the default."""
        return self.purpose_policies.get(purpose, self.otp_policy)

    def __post_init__(self) -> None:
        if not self.project_id or not self.project_id.strip():
            raise ConfigurationError("project_id must be a non-empty string.")
        if self.secret_key is not None and len(self.secret_key) < 16:
            raise ConfigurationError("secret_key must be at least 16 characters long.")
