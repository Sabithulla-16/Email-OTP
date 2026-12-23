"""Structured logger interface with automatic redaction of OTPs and secrets."""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, Mapping, Protocol, runtime_checkable

_SENSITIVE_KEYS = frozenset(
    {
        "otp",
        "code",
        "otp_code",
        "otp_hash",
        "password",
        "smtp_password",
        "secret",
        "secret_key",
        "pepper",
        "api_key",
        "apikey",
        "authorization",
        "token",
        "access_token",
        "html_body",
        "text_body",
        "body",
        "database_url",
        "dsn",
    }
)

_TOKEN_PATTERN = re.compile(r"(Bearer\s+\S+|vlt_(?:live|test)_[A-Za-z0-9_-]+)", re.IGNORECASE)


def redact_value(key: str, value: Any) -> Any:
    """Redact sensitive values based on field name or token pattern."""
    if key.lower() in _SENSITIVE_KEYS:
        return "<redacted>"
    if isinstance(value, str):
        return _TOKEN_PATTERN.sub("<redacted>", value)
    if isinstance(value, Mapping):
        return redact_dict(value)
    return value


def redact_dict(data: Mapping[str, Any]) -> Dict[str, Any]:
    """Return a copy of a mapping with all sensitive keys/tokens scrubbed."""
    return {str(k): redact_value(str(k), v) for k, v in data.items()}


@runtime_checkable
class Logger(Protocol):
    """Injectable logger interface."""

    def debug(self, event: str, **context: Any) -> None: ...
    def info(self, event: str, **context: Any) -> None: ...
    def warning(self, event: str, **context: Any) -> None: ...
    def error(self, event: str, **context: Any) -> None: ...


class NullLogger:
    """No-op logger (safe default when no logger is configured)."""

    def debug(self, event: str, **context: Any) -> None:
        return None

    def info(self, event: str, **context: Any) -> None:
        return None

    def warning(self, event: str, **context: Any) -> None:
        return None

    def error(self, event: str, **context: Any) -> None:
        return None


class RedactingLogger:
    """Wraps Python stdlib logging.Logger and scrubs OTPs, secrets, and tokens."""

    def __init__(self, logger: logging.Logger | None = None, name: str = "valtry") -> None:
        self._logger = logger or logging.getLogger(name)

    def _emit(self, level: int, event: str, context: Dict[str, Any]) -> None:
        safe_event = _TOKEN_PATTERN.sub("<redacted>", str(event))
        safe_ctx = redact_dict(context)
        if safe_ctx:
            self._logger.log(level, "%s | %s", safe_event, safe_ctx)
        else:
            self._logger.log(level, "%s", safe_event)

    def debug(self, event: str, **context: Any) -> None:
        self._emit(logging.DEBUG, event, context)

    def info(self, event: str, **context: Any) -> None:
        self._emit(logging.INFO, event, context)

    def warning(self, event: str, **context: Any) -> None:
        self._emit(logging.WARNING, event, context)

    def error(self, event: str, **context: Any) -> None:
        self._emit(logging.ERROR, event, context)
