"""Injectable UTC clock interface for deterministic testing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Protocol, runtime_checkable


@runtime_checkable
class Clock(Protocol):
    """Protocol returning timezone-aware UTC timestamps."""

    def now(self) -> datetime:
        """Return the current UTC datetime (tzinfo=timezone.utc)."""
        ...


class SystemClock:
    """Default production clock using timezone-aware UTC time."""

    def now(self) -> datetime:
        return datetime.now(timezone.utc)


class FixedClock:
    """Controllable clock for unit and integration tests."""

    def __init__(self, initial: datetime | None = None) -> None:
        if initial is None:
            self._current = datetime.now(timezone.utc)
        elif initial.tzinfo is None:
            self._current = initial.replace(tzinfo=timezone.utc)
        else:
            self._current = initial.astimezone(timezone.utc)

    def now(self) -> datetime:
        return self._current

    def advance(self, *, seconds: float = 0, minutes: float = 0, hours: float = 0, days: float = 0) -> datetime:
        self._current = self._current + timedelta(
            seconds=seconds, minutes=minutes, hours=hours, days=days
        )
        return self._current

    def set(self, dt: datetime) -> None:
        self._current = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
