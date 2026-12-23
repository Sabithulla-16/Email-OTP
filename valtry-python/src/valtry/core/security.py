"""Cryptographic security primitives for Valtry.

Uses Python's standard `secrets`, `hmac`, and `hashlib` modules:
- CSPRNG opaque identifiers.
- Keyed HMAC-SHA256 hashing bound to (project_id, otp_id, generation, code).
- Constant-time comparison via hmac.compare_digest.
- No plaintext OTPs persisted anywhere in SQL or logs.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets


def generate_opaque_id(nbytes: int = 18) -> str:
    """Generate a URL-safe cryptographically random identifier."""
    return secrets.token_urlsafe(nbytes)


def generate_secret_key(nbytes: int = 32) -> str:
    """Generate a cryptographically random HMAC pepper/secret key."""
    return secrets.token_urlsafe(nbytes)


def hmac_sha256(secret_key: str, value: str) -> str:
    """Compute a hex-encoded HMAC-SHA256 digest."""
    return hmac.new(
        secret_key.encode("utf-8"),
        value.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def hash_otp(
    secret_key: str,
    *,
    project_id: str,
    otp_id: str,
    generation: int,
    code: str,
    case_sensitive: bool = False,
) -> str:
    """Hash an OTP code with HMAC-SHA256 bound to project, record ID, and generation.

    This prevents cross-project, cross-request, and cross-resend replay collisions
    even if two OTPs happen to share the same code value.
    """
    normalized = code.strip() if case_sensitive else code.strip().upper()
    payload = f"v2:{project_id}:{otp_id}:g{generation}:{normalized}"
    return hmac_sha256(secret_key, payload)


def hash_identifier(secret_key: str, namespace: str, value: str) -> str:
    """Pseudonymize identifiers (email addresses, IP addresses) via keyed HMAC-SHA256."""
    normalized = value.strip().lower()
    return hmac_sha256(secret_key, f"{namespace}:{normalized}")


def constant_time_equals(a: str, b: str) -> bool:
    """Timing-safe string equality comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
