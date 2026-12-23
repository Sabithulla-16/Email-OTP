"""Typed exception hierarchy for Valtry."""

from __future__ import annotations

from typing import Optional


class ValtryError(Exception):
    """Base exception for all Valtry errors."""

    def __init__(self, message: str, *, code: str = "valtry_error", safe_message: Optional[str] = None) -> None:
        super().__init__(message)
        self.code = code
        self.safe_message = safe_message or message


# --- Configuration / Validation ---


class ConfigurationError(ValtryError):
    """Raised when Valtry or a provider is misconfigured."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="configuration_error")


class ValidationError(ValtryError):
    """Raised when caller input fails validation."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="validation_error")


# --- OTP Lifecycle ---


class OTPError(ValtryError):
    """Base exception for OTP lifecycle errors."""


class OTPNotFoundError(OTPError):
    """Raised when no matching active OTP exists."""

    def __init__(self, message: str = "Invalid or expired verification code.") -> None:
        super().__init__(message, code="otp_not_found", safe_message="Invalid or expired verification code.")


class OTPInvalidError(OTPError):
    """Raised when the provided OTP code does not match."""

    def __init__(
        self,
        message: str = "Invalid verification code.",
        *,
        attempts_remaining: Optional[int] = None,
        safe_message: Optional[str] = None,
    ) -> None:
        super().__init__(
            message,
            code="otp_invalid",
            safe_message=safe_message or "Invalid verification code.",
        )
        self.attempts_remaining = attempts_remaining


class OTPExpiredError(OTPError):
    """Raised when the OTP has expired."""

    def __init__(self, message: str = "Verification code has expired.") -> None:
        super().__init__(message, code="otp_expired", safe_message="Verification code has expired.")


class OTPAlreadyUsedError(OTPError):
    """Raised when an OTP has already been consumed (replay attempt)."""

    def __init__(self, message: str = "Verification code has already been used.") -> None:
        super().__init__(message, code="otp_already_used", safe_message="Invalid or expired verification code.")


class OTPMaxAttemptsError(OTPError):
    """Raised when maximum verification attempts have been exceeded."""

    def __init__(self, message: str = "Maximum verification attempts exceeded.") -> None:
        super().__init__(message, code="otp_max_attempts", safe_message="Maximum verification attempts exceeded.")


class OTPSupersededError(OTPError):
    """Raised when an OTP has been invalidated by a newer request or resend."""

    def __init__(self, message: str = "Verification code is no longer valid.") -> None:
        super().__init__(message, code="otp_superseded", safe_message="Invalid or expired verification code.")


# --- Rate Limiting & Resend ---


class RateLimitError(ValtryError):
    """Raised when a rate limit or cooldown is exceeded."""

    def __init__(
        self,
        message: str = "Too many requests. Please try again later.",
        *,
        retry_after_seconds: Optional[int] = None,
        bucket: Optional[str] = None,
    ) -> None:
        super().__init__(message, code="rate_limit_exceeded", safe_message="Too many requests. Please try again later.")
        self.retry_after_seconds = retry_after_seconds
        self.bucket = bucket


class ResendCooldownError(RateLimitError):
    """Raised when a resend is requested before the cooldown expires."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(
            f"Please wait {retry_after_seconds} seconds before requesting a new code.",
            retry_after_seconds=retry_after_seconds,
            bucket="resend_cooldown",
        )
        self.code = "resend_cooldown"


class ResendLimitExceededError(RateLimitError):
    """Raised when the maximum resend count for an OTP session is reached."""

    def __init__(self, message: str = "Maximum resend limit reached.") -> None:
        super().__init__(message, bucket="resend_max")
        self.code = "resend_limit_exceeded"


# --- Email Delivery ---


class EmailProviderError(ValtryError):
    """Base exception for email delivery failures."""

    def __init__(self, message: str, *, provider: str = "unknown", retryable: bool = False, code: str = "email_error") -> None:
        super().__init__(message, code=code, safe_message="Failed to send verification email.")
        self.provider = provider
        self.retryable = retryable


class EmailTimeoutError(EmailProviderError):
    """Raised when an email provider times out."""

    def __init__(self, message: str = "Email provider timed out.", *, provider: str = "unknown") -> None:
        super().__init__(message, provider=provider, retryable=True, code="email_timeout")


class EmailAuthenticationError(EmailProviderError):
    """Raised when email provider authentication fails (never retryable)."""

    def __init__(self, message: str = "Email provider authentication failed.", *, provider: str = "unknown") -> None:
        super().__init__(message, provider=provider, retryable=False, code="email_auth_failed")


class EmailDeliveryError(EmailProviderError):
    """Raised when email delivery is rejected or fails."""


# --- Storage ---


class StorageError(ValtryError):
    """Base exception for SQL storage errors."""

    def __init__(self, message: str, *, code: str = "storage_error") -> None:
        super().__init__(message, code=code, safe_message="A storage error occurred.")


class StorageConnectionError(StorageError):
    """Raised when the database connection fails."""

    def __init__(self, message: str = "Database connection failed.") -> None:
        super().__init__(message, code="storage_connection_error")


class StorageConcurrencyError(StorageError):
    """Raised when an atomic/concurrent database operation conflicts."""

    def __init__(self, message: str = "Concurrent update conflict.") -> None:
        super().__init__(message, code="storage_concurrency_error")


class UnsupportedCapabilityError(StorageError):
    """Raised when a custom SQL adapter lacks a mandatory production capability."""

    def __init__(self, message: str) -> None:
        super().__init__(message, code="unsupported_capability")


# --- Hosted Client ---


class HostedAPIError(ValtryError):
    """Raised when the Valtry Hosted API returns an error."""

    def __init__(self, message: str, *, status_code: Optional[int] = None, code: str = "hosted_api_error") -> None:
        super().__init__(message, code=code)
        self.status_code = status_code
