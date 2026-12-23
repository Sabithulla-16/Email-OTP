"""Valtry — Provider-independent, SQL-only Python OTP framework."""

from valtry.client import AsyncValtry, Valtry
from valtry.config import (
    EmailConfig,
    OTPPolicy,
    PoolConfig,
    RateLimitPolicy,
    RetryPolicy,
    ValtryConfig,
)
from valtry.models import (
    DeliveryResult,
    DeliveryStatus,
    EmailMessage,
    OTPCharset,
    OTPPurpose,
    OTPRecord,
    OTPStatus,
    SendOTPResult,
    StorageCapabilities,
    UsageInfo,
    VerificationFailureReason,
    VerifyOTPResult,
)

__version__ = "0.1.0"

__all__ = [
    "AsyncValtry",
    "DeliveryResult",
    "DeliveryStatus",
    "EmailConfig",
    "EmailMessage",
    "OTPCharset",
    "OTPPolicy",
    "OTPPurpose",
    "OTPRecord",
    "OTPStatus",
    "PoolConfig",
    "RateLimitPolicy",
    "RetryPolicy",
    "SendOTPResult",
    "StorageCapabilities",
    "UsageInfo",
    "Valtry",
    "ValtryConfig",
    "VerificationFailureReason",
    "VerifyOTPResult",
    "__version__",
]
