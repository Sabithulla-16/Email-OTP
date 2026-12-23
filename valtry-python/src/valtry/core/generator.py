"""Cryptographically secure OTP generator using Python's secrets module."""

from __future__ import annotations

import secrets
import string

from valtry.config import OTPPolicy
from valtry.exceptions import ConfigurationError
from valtry.models import OTPCharset

_NUMERIC_CHARS = string.digits
_ALPHANUMERIC_CHARS = string.ascii_letters + string.digits
_ALPHANUMERIC_UPPER_CHARS = string.ascii_uppercase + string.digits


def resolve_charset(charset: OTPCharset, custom_charset: str | None = None) -> str:
    """Resolve the character alphabet for OTP generation."""
    if charset == OTPCharset.NUMERIC:
        return _NUMERIC_CHARS
    if charset == OTPCharset.ALPHANUMERIC:
        return _ALPHANUMERIC_CHARS
    if charset == OTPCharset.ALPHANUMERIC_UPPER:
        return _ALPHANUMERIC_UPPER_CHARS
    if charset == OTPCharset.CUSTOM:
        if not custom_charset or len(set(custom_charset)) < 2:
            raise ConfigurationError("custom_charset must contain at least 2 unique characters.")
        return "".join(dict.fromkeys(custom_charset))
    raise ConfigurationError(f"Unsupported OTP charset: {charset!r}")


class OTPGenerator:
    """Generates cryptographically secure OTP codes."""

    def __init__(self, policy: OTPPolicy | None = None) -> None:
        self._default_policy = policy or OTPPolicy()

    def generate(self, policy: OTPPolicy | None = None) -> str:
        """Generate a single OTP code using `secrets.choice` / `secrets.randbelow`."""
        active = policy or self._default_policy
        alphabet = resolve_charset(active.charset, active.custom_charset)
        return "".join(secrets.choice(alphabet) for _ in range(active.length))
