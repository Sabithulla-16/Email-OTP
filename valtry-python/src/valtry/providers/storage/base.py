"""Standardized SQL-only storage interfaces (sync & async).

All persistent storage in Valtry uses SQL databases.
Logical responsibilities are separated into four interfaces:
- OTPStore: OTP lifecycle, atomic verification/consumption, expiration, invalidation.
- RateLimitStore: Persistent SQL rate limits and sliding-window counters.
- AuditStore: Security & lifecycle audit events (no plaintext OTPs/credentials).
- ProjectStore: Project configurations (no plaintext credentials).

Custom SQL adapters must implement `capabilities` accurately. If
`capabilities.atomic_verify` is False, Valtry rejects the adapter when
`require_atomic_storage=True`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, List, Optional, Sequence

from valtry.models import (
    AuditEvent,
    CleanupResult,
    OTPRecord,
    ProjectConfig,
    RateLimitResult,
    StorageCapabilities,
    VerificationOutcome,
)


# ---------------------------------------------------------------------------
# Synchronous interfaces
# ---------------------------------------------------------------------------


class OTPStore(ABC):
    """Persistent SQL store for OTP records with atomic verification."""

    @property
    @abstractmethod
    def capabilities(self) -> StorageCapabilities:
        """Declare supported concurrency and database capabilities."""

    @abstractmethod
    def initialize(self) -> None:
        """Create tables/indexes or apply migrations idempotently."""

    @abstractmethod
    def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None:
        """Persist a new OTP record, optionally superseding older pending OTPs."""

    @abstractmethod
    def get_latest_active_otp(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
    ) -> Optional[OTPRecord]:
        """Return the latest pending OTP record for (project_id, email_hash, purpose)."""

    @abstractmethod
    def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]:
        """Return an OTP record by its primary key."""

    @abstractmethod
    def invalidate_previous(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        now: datetime,
    ) -> int:
        """Mark all pending OTPs for (project_id, email_hash, purpose) as superseded."""

    @abstractmethod
    def atomic_verify_and_consume(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        candidate_hash_fn: Any,
        now: datetime,
    ) -> VerificationOutcome:
        """Atomically verify and consume the latest active OTP.

        `candidate_hash_fn(record: OTPRecord) -> str` computes the HMAC hash
        for the candidate code bound to `record.id` and `record.generation`.

        MUST execute inside a transaction with database-appropriate locking
        (e.g., SQLite BEGIN IMMEDIATE, PostgreSQL/MySQL SELECT ... FOR UPDATE,
        MSSQL WITH (UPDLOCK, ROWLOCK)) so two concurrent calls can NEVER both
        succeed in consuming the same OTP.
        """

    @abstractmethod
    def cleanup_expired(
        self,
        *,
        now: datetime,
        retention_days: int = 30,
    ) -> CleanupResult:
        """Mark expired pending OTPs and purge records older than retention_days."""

    def close(self) -> None:
        """Release database connections/resources."""


class RateLimitStore(ABC):
    """Persistent SQL store for sliding-window rate limits."""

    @abstractmethod
    def check_and_record(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> RateLimitResult:
        """Atomically check a rate-limit bucket and record the event if allowed."""

    @abstractmethod
    def get_count(
        self,
        *,
        bucket: str,
        key_hash: str,
        window_seconds: int,
        now: datetime,
    ) -> int:
        """Return the number of recorded events within the sliding window."""


class AuditStore(ABC):
    """Persistent SQL store for security and lifecycle audit events."""

    @abstractmethod
    def record_event(self, event: AuditEvent) -> None:
        """Persist a redacted audit event (never plaintext OTPs or credentials)."""

    @abstractmethod
    def list_events(
        self,
        *,
        project_id: Optional[str] = None,
        action: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        """List recent audit events ordered newest-first."""


class ProjectStore(ABC):
    """Persistent SQL store for project/application configurations."""

    @abstractmethod
    def save_project(self, project: ProjectConfig) -> None:
        """Create or update a project configuration record."""

    @abstractmethod
    def get_project(self, project_id: str) -> Optional[ProjectConfig]:
        """Retrieve a project configuration by identifier."""

    @abstractmethod
    def list_projects(self) -> Sequence[ProjectConfig]:
        """List configured projects."""


# ---------------------------------------------------------------------------
# Asynchronous interfaces
# ---------------------------------------------------------------------------


class AsyncOTPStore(ABC):
    """Asynchronous persistent SQL store for OTP records with atomic verification."""

    @property
    @abstractmethod
    def capabilities(self) -> StorageCapabilities: ...

    @abstractmethod
    async def initialize(self) -> None: ...

    @abstractmethod
    async def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None: ...

    @abstractmethod
    async def get_latest_active_otp(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
    ) -> Optional[OTPRecord]: ...

    @abstractmethod
    async def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]: ...

    @abstractmethod
    async def invalidate_previous(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        now: datetime,
    ) -> int: ...

    @abstractmethod
    async def atomic_verify_and_consume(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        candidate_hash_fn: Any,
        now: datetime,
    ) -> VerificationOutcome: ...

    @abstractmethod
    async def cleanup_expired(
        self,
        *,
        now: datetime,
        retention_days: int = 30,
    ) -> CleanupResult: ...

    async def close(self) -> None:
        return None


class AsyncRateLimitStore(ABC):
    """Asynchronous persistent SQL store for sliding-window rate limits."""

    @abstractmethod
    async def check_and_record(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> RateLimitResult: ...

    @abstractmethod
    async def get_count(
        self,
        *,
        bucket: str,
        key_hash: str,
        window_seconds: int,
        now: datetime,
    ) -> int: ...


class AsyncAuditStore(ABC):
    """Asynchronous persistent SQL store for security and lifecycle audit events."""

    @abstractmethod
    async def record_event(self, event: AuditEvent) -> None: ...

    @abstractmethod
    async def list_events(
        self,
        *,
        project_id: Optional[str] = None,
        action: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]: ...


class AsyncProjectStore(ABC):
    """Asynchronous persistent SQL store for project configurations."""

    @abstractmethod
    async def save_project(self, project: ProjectConfig) -> None: ...

    @abstractmethod
    async def get_project(self, project_id: str) -> Optional[ProjectConfig]: ...

    @abstractmethod
    async def list_projects(self) -> Sequence[ProjectConfig]: ...
