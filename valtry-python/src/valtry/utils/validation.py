"""Input validation, normalization, and credential masking helpers."""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlsplit, urlunsplit

from valtry.exceptions import ValidationError

_EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_PURPOSE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")


def normalize_email(email: str) -> str:
    """Validate and normalize an email address to lowercase stripped form."""
    if not isinstance(email, str):
        raise ValidationError("Email must be a string.")
    cleaned = email.strip().lower()
    if not cleaned or len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise ValidationError("Invalid email address format.")
    return cleaned


def normalize_purpose(purpose: str) -> str:
    """Validate and normalize an OTP verification purpose identifier."""
    if not isinstance(purpose, str):
        raise ValidationError("Purpose must be a string.")
    cleaned = purpose.strip().lower()
    if not _PURPOSE_RE.match(cleaned):
        raise ValidationError(
            "Purpose must be 1-64 chars matching [a-z0-9][a-z0-9_.-]*."
        )
    return cleaned


def normalize_otp_code(code: str, *, case_sensitive: bool = False) -> str:
    """Strip whitespace from a submitted OTP code."""
    if not isinstance(code, str):
        raise ValidationError("OTP code must be a string.")
    cleaned = code.strip()
    if not cleaned:
        raise ValidationError("OTP code cannot be empty.")
    return cleaned if case_sensitive else cleaned.upper()


def redact_database_url(database_url: str) -> str:
    """Mask password credentials in a database URL before logging or raising errors."""
    if not database_url:
        return "<empty>"
    try:
        parts = urlsplit(database_url)
        if parts.password is None:
            return database_url
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        user = parts.username or ""
        netloc = f"{user}:***@{host}" if user else f"***@{host}"
        return urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except Exception:
        return "<redacted-db-url>"


def mask_secret(value: Optional[str], visible_prefix: int = 4) -> str:
    """Return a masked representation of a secret/API key."""
    if not value:
        return "<empty>"
    if len(value) <= visible_prefix:
        return "***"
    return f"{value[:visible_prefix]}***"
