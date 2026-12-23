"""Zero-dependency SQLite storage adapter using Python's stdlib sqlite3.

Implements all four logical SQL interfaces:
- OTPStore
- RateLimitStore
- AuditStore
- ProjectStore

Concurrency guarantees:
- File-backed databases enable WAL mode + busy_timeout.
- All mutating / verify / rate-limit operations execute inside `BEGIN IMMEDIATE`
  transactions protected by a threading.RLock so two concurrent callers in the
  same process OR across processes can never both consume the same OTP.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from datetime import datetime, timedelta
from typing import Any, List, Optional, Sequence

from valtry.core.security import constant_time_equals
from valtry.exceptions import StorageConnectionError, StorageError
from valtry.models import (
    AuditEvent,
    CleanupResult,
    OTPRecord,
    OTPStatus,
    ProjectConfig,
    RateLimitResult,
    StorageCapabilities,
    VerificationFailureReason,
    VerificationOutcome,
)
from valtry.providers.storage._sql_dialect import (
    from_epoch_ms,
    schema_statements_for_dialect,
    to_epoch_ms,
)
from valtry.providers.storage.base import (
    AsyncAuditStore,
    AsyncOTPStore,
    AsyncProjectStore,
    AsyncRateLimitStore,
    AuditStore,
    OTPStore,
    ProjectStore,
    RateLimitStore,
)


def _normalize_sqlite_path(database_url: str) -> str:
    if database_url == ":memory:" or database_url == "sqlite:///:memory:":
        return ":memory:"
    if database_url.startswith("sqlite+aiosqlite:///"):
        return database_url[len("sqlite+aiosqlite:///") :]
    if database_url.startswith("sqlite:///"):
        return database_url[len("sqlite:///") :]
    if database_url.startswith("sqlite://"):
        return database_url[len("sqlite://") :]
    return database_url


def _row_to_otp_record(row: sqlite3.Row) -> OTPRecord:
    return OTPRecord(
        id=row["id"],
        project_id=row["project_id"],
        email_hash=row["email_hash"],
        purpose=row["purpose"],
        otp_hash=row["otp_hash"],
        otp_length=row["otp_length"],
        generation=row["generation"],
        attempts=row["attempts"],
        max_attempts=row["max_attempts"],
        resend_count=row["resend_count"],
        max_resends=row["max_resends"],
        status=OTPStatus(row["status"]),
        requester_ip_hash=row["requester_ip_hash"],
        expires_at=from_epoch_ms(row["expires_at_ms"]),
        max_lifetime_at=from_epoch_ms(row["max_lifetime_at_ms"]),
        last_sent_at=from_epoch_ms(row["last_sent_at_ms"]),
        verified_at=from_epoch_ms(row["verified_at_ms"]) if row["verified_at_ms"] is not None else None,
        created_at=from_epoch_ms(row["created_at_ms"]),
        updated_at=from_epoch_ms(row["updated_at_ms"]),
    )


class SQLiteStore(OTPStore, RateLimitStore, AuditStore, ProjectStore):
    """Thread-safe, WAL-enabled SQLite implementation of all Valtry SQL stores."""

    def __init__(
        self,
        database_url: str = "sqlite:///valtry.db",
        *,
        busy_timeout_ms: int = 5000,
        auto_initialize: bool = True,
    ) -> None:
        self._path = _normalize_sqlite_path(database_url)
        self._busy_timeout_ms = busy_timeout_ms
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(
                self._path,
                timeout=busy_timeout_ms / 1000.0,
                isolation_level=None,  # Explicit transaction control
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
            if self._path != ":memory:":
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")
        except sqlite3.Error as exc:
            raise StorageConnectionError("Failed to open SQLite database.") from exc

        if auto_initialize:
            self.initialize()

    @property
    def capabilities(self) -> StorageCapabilities:
        return StorageCapabilities(
            atomic_verify=True,
            transactional_rate_limit=True,
            dialect="sqlite",
            supports_row_locking=False,  # Uses BEGIN IMMEDIATE write locks
            supports_async=False,
        )

    def _begin_immediate(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")

    def initialize(self) -> None:
        with self._lock:
            try:
                self._begin_immediate()
                for stmt in schema_statements_for_dialect("sqlite"):
                    self._conn.execute(stmt)
                self._conn.execute(
                    "INSERT OR IGNORE INTO valtry_schema_migrations (version, applied_at_ms) VALUES (?, ?)",
                    ("001_init", to_epoch_ms(datetime.utcnow())),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed to initialize SQLite schema.") from exc

    # --- OTPStore ---

    def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None:
        with self._lock:
            try:
                self._begin_immediate()
                now_ms = to_epoch_ms(record.updated_at)
                if invalidate_previous:
                    self._conn.execute(
                        """UPDATE valtry_otp_records
                           SET status = 'superseded', updated_at_ms = ?
                           WHERE project_id = ? AND email_hash = ? AND purpose = ? AND status = 'pending'""",
                        (now_ms, record.project_id, record.email_hash, record.purpose),
                    )
                self._conn.execute(
                    """INSERT INTO valtry_otp_records (
                        id, project_id, email_hash, purpose, otp_hash, otp_length,
                        generation, attempts, max_attempts, resend_count, max_resends,
                        status, requester_ip_hash, expires_at_ms, max_lifetime_at_ms,
                        last_sent_at_ms, verified_at_ms, created_at_ms, updated_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        record.id,
                        record.project_id,
                        record.email_hash,
                        record.purpose,
                        record.otp_hash,
                        record.otp_length,
                        record.generation,
                        record.attempts,
                        record.max_attempts,
                        record.resend_count,
                        record.max_resends,
                        record.status.value,
                        record.requester_ip_hash,
                        to_epoch_ms(record.expires_at),
                        to_epoch_ms(record.max_lifetime_at),
                        to_epoch_ms(record.last_sent_at),
                        to_epoch_ms(record.verified_at) if record.verified_at else None,
                        to_epoch_ms(record.created_at),
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed to save OTP record.") from exc

    def get_latest_active_otp(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
    ) -> Optional[OTPRecord]:
        with self._lock:
            row = self._conn.execute(
                """SELECT * FROM valtry_otp_records
                   WHERE project_id = ? AND email_hash = ? AND purpose = ? AND status = 'pending'
                   ORDER BY created_at_ms DESC, generation DESC
                   LIMIT 1""",
                (project_id, email_hash, purpose),
            ).fetchone()
            return _row_to_otp_record(row) if row else None

    def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM valtry_otp_records WHERE id = ?",
                (otp_id,),
            ).fetchone()
            return _row_to_otp_record(row) if row else None

    def invalidate_previous(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        now: datetime,
    ) -> int:
        with self._lock:
            try:
                self._begin_immediate()
                cur = self._conn.execute(
                    """UPDATE valtry_otp_records
                       SET status = 'superseded', updated_at_ms = ?
                       WHERE project_id = ? AND email_hash = ? AND purpose = ? AND status = 'pending'""",
                    (to_epoch_ms(now), project_id, email_hash, purpose),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed to invalidate previous OTPs.") from exc

    def atomic_verify_and_consume(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        candidate_hash_fn: Any,
        now: datetime,
    ) -> VerificationOutcome:
        now_ms = to_epoch_ms(now)
        with self._lock:
            try:
                self._begin_immediate()
                row = self._conn.execute(
                    """SELECT * FROM valtry_otp_records
                       WHERE project_id = ? AND email_hash = ? AND purpose = ? AND status = 'pending'
                       ORDER BY created_at_ms DESC, generation DESC
                       LIMIT 1""",
                    (project_id, email_hash, purpose),
                ).fetchone()

                if row is None:
                    # Inspect latest record of any status for accurate outcome reason.
                    last = self._conn.execute(
                        """SELECT * FROM valtry_otp_records
                           WHERE project_id = ? AND email_hash = ? AND purpose = ?
                           ORDER BY created_at_ms DESC, generation DESC
                           LIMIT 1""",
                        (project_id, email_hash, purpose),
                    ).fetchone()
                    self._conn.execute("COMMIT")
                    if last is None:
                        return VerificationOutcome(
                            verified=False,
                            status=OTPStatus.EXPIRED,
                            reason=VerificationFailureReason.NOT_FOUND,
                        )
                    last_status = OTPStatus(last["status"])
                    reason_map = {
                        OTPStatus.VERIFIED: VerificationFailureReason.ALREADY_USED,
                        OTPStatus.EXPIRED: VerificationFailureReason.EXPIRED,
                        OTPStatus.EXHAUSTED: VerificationFailureReason.MAX_ATTEMPTS,
                        OTPStatus.SUPERSEDED: VerificationFailureReason.SUPERSEDED,
                    }
                    return VerificationOutcome(
                        verified=False,
                        status=last_status,
                        reason=reason_map.get(last_status, VerificationFailureReason.NOT_FOUND),
                        attempts=last["attempts"],
                        max_attempts=last["max_attempts"],
                        otp_id=last["id"],
                        generation=last["generation"],
                    )

                record = _row_to_otp_record(row)
                effective_expiry_ms = min(row["expires_at_ms"], row["max_lifetime_at_ms"])
                if now_ms >= effective_expiry_ms:
                    self._conn.execute(
                        "UPDATE valtry_otp_records SET status = 'expired', updated_at_ms = ? WHERE id = ?",
                        (now_ms, record.id),
                    )
                    self._conn.execute("COMMIT")
                    return VerificationOutcome(
                        verified=False,
                        status=OTPStatus.EXPIRED,
                        reason=VerificationFailureReason.EXPIRED,
                        attempts=record.attempts,
                        max_attempts=record.max_attempts,
                        otp_id=record.id,
                        generation=record.generation,
                    )

                if record.attempts >= record.max_attempts:
                    self._conn.execute(
                        "UPDATE valtry_otp_records SET status = 'exhausted', updated_at_ms = ? WHERE id = ?",
                        (now_ms, record.id),
                    )
                    self._conn.execute("COMMIT")
                    return VerificationOutcome(
                        verified=False,
                        status=OTPStatus.EXHAUSTED,
                        reason=VerificationFailureReason.MAX_ATTEMPTS,
                        attempts=record.attempts,
                        max_attempts=record.max_attempts,
                        otp_id=record.id,
                        generation=record.generation,
                    )

                candidate_hash = candidate_hash_fn(record)
                if constant_time_equals(record.otp_hash, candidate_hash):
                    cur = self._conn.execute(
                        """UPDATE valtry_otp_records
                           SET status = 'verified', verified_at_ms = ?, updated_at_ms = ?
                           WHERE id = ? AND status = 'pending'""",
                        (now_ms, now_ms, record.id),
                    )
                    if cur.rowcount != 1:
                        self._conn.execute("ROLLBACK")
                        return VerificationOutcome(
                            verified=False,
                            status=OTPStatus.VERIFIED,
                            reason=VerificationFailureReason.ALREADY_USED,
                            otp_id=record.id,
                            generation=record.generation,
                        )
                    self._conn.execute("COMMIT")
                    return VerificationOutcome(
                        verified=True,
                        status=OTPStatus.VERIFIED,
                        attempts=record.attempts,
                        max_attempts=record.max_attempts,
                        otp_id=record.id,
                        generation=record.generation,
                    )

                new_attempts = record.attempts + 1
                new_status = OTPStatus.EXHAUSTED if new_attempts >= record.max_attempts else OTPStatus.PENDING
                self._conn.execute(
                    """UPDATE valtry_otp_records
                       SET attempts = ?, status = ?, updated_at_ms = ?
                       WHERE id = ? AND status = 'pending'""",
                    (new_attempts, new_status.value, now_ms, record.id),
                )
                self._conn.execute("COMMIT")
                return VerificationOutcome(
                    verified=False,
                    status=new_status,
                    reason=(
                        VerificationFailureReason.MAX_ATTEMPTS
                        if new_status == OTPStatus.EXHAUSTED
                        else VerificationFailureReason.INVALID_CODE
                    ),
                    attempts=new_attempts,
                    max_attempts=record.max_attempts,
                    otp_id=record.id,
                    generation=record.generation,
                )
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed during atomic OTP verification.") from exc

    def cleanup_expired(
        self,
        *,
        now: datetime,
        retention_days: int = 30,
    ) -> CleanupResult:
        now_ms = to_epoch_ms(now)
        cutoff_ms = to_epoch_ms(now - timedelta(days=retention_days))
        rl_cutoff_ms = to_epoch_ms(now - timedelta(days=2))
        with self._lock:
            try:
                self._begin_immediate()
                marked = self._conn.execute(
                    """UPDATE valtry_otp_records
                       SET status = 'expired', updated_at_ms = ?
                       WHERE status = 'pending' AND (expires_at_ms <= ? OR max_lifetime_at_ms <= ?)""",
                    (now_ms, now_ms, now_ms),
                ).rowcount
                old_otps = self._conn.execute(
                    "DELETE FROM valtry_otp_records WHERE created_at_ms < ?",
                    (cutoff_ms,),
                ).rowcount
                rl_deleted = self._conn.execute(
                    "DELETE FROM valtry_rate_limit_events WHERE created_at_ms < ?",
                    (rl_cutoff_ms,),
                ).rowcount
                audit_deleted = self._conn.execute(
                    "DELETE FROM valtry_audit_events WHERE created_at_ms < ?",
                    (cutoff_ms,),
                ).rowcount
                self._conn.execute("COMMIT")
                return CleanupResult(
                    expired_otps_marked=marked,
                    old_otps_deleted=old_otps,
                    rate_limit_events_deleted=rl_deleted,
                    audit_events_deleted=audit_deleted,
                )
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed during SQLite cleanup.") from exc

    # --- RateLimitStore ---

    def check_and_record(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> RateLimitResult:
        now_ms = to_epoch_ms(now)
        window_start_ms = now_ms - (window_seconds * 1000)
        with self._lock:
            try:
                self._begin_immediate()
                row = self._conn.execute(
                    """SELECT COUNT(*) AS cnt, MIN(created_at_ms) AS oldest
                       FROM valtry_rate_limit_events
                       WHERE bucket = ? AND key_hash = ? AND created_at_ms > ?""",
                    (bucket, key_hash, window_start_ms),
                ).fetchone()
                count = int(row["cnt"])
                if count >= limit:
                    oldest = row["oldest"] or now_ms
                    retry_after = max(1, int(((oldest + window_seconds * 1000) - now_ms + 999) // 1000))
                    self._conn.execute("COMMIT")
                    return RateLimitResult(
                        allowed=False,
                        bucket=bucket,
                        current_count=count,
                        limit=limit,
                        retry_after_seconds=retry_after,
                    )
                self._conn.execute(
                    "INSERT INTO valtry_rate_limit_events (bucket, key_hash, created_at_ms) VALUES (?, ?, ?)",
                    (bucket, key_hash, now_ms),
                )
                self._conn.execute("COMMIT")
                return RateLimitResult(
                    allowed=True,
                    bucket=bucket,
                    current_count=count + 1,
                    limit=limit,
                )
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed during rate-limit check.") from exc

    def get_count(
        self,
        *,
        bucket: str,
        key_hash: str,
        window_seconds: int,
        now: datetime,
    ) -> int:
        window_start_ms = to_epoch_ms(now) - (window_seconds * 1000)
        with self._lock:
            row = self._conn.execute(
                """SELECT COUNT(*) AS cnt FROM valtry_rate_limit_events
                   WHERE bucket = ? AND key_hash = ? AND created_at_ms > ?""",
                (bucket, key_hash, window_start_ms),
            ).fetchone()
            return int(row["cnt"])

    # --- AuditStore ---

    def record_event(self, event: AuditEvent) -> None:
        with self._lock:
            try:
                self._begin_immediate()
                self._conn.execute(
                    """INSERT INTO valtry_audit_events (
                        id, project_id, actor_type, actor_id, action,
                        target_type, target_id, ip_hash, metadata_json, created_at_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        event.id,
                        event.project_id,
                        event.actor_type,
                        event.actor_id,
                        event.action,
                        event.target_type,
                        event.target_id,
                        event.ip_hash,
                        json.dumps(event.metadata, default=str),
                        to_epoch_ms(event.created_at),
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed to record audit event.") from exc

    def list_events(
        self,
        *,
        project_id: Optional[str] = None,
        action: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        clauses: List[str] = []
        params: List[Any] = []
        if project_id is not None:
            clauses.append("project_id = ?")
            params.append(project_id)
        if action is not None:
            clauses.append("action = ?")
            params.append(action)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM valtry_audit_events {where} ORDER BY created_at_ms DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            AuditEvent(
                id=r["id"],
                project_id=r["project_id"],
                actor_type=r["actor_type"],
                actor_id=r["actor_id"],
                action=r["action"],
                target_type=r["target_type"],
                target_id=r["target_id"],
                ip_hash=r["ip_hash"],
                metadata=json.loads(r["metadata_json"] or "{}"),
                created_at=from_epoch_ms(r["created_at_ms"]),
            )
            for r in rows
        ]

    # --- ProjectStore ---

    def save_project(self, project: ProjectConfig) -> None:
        now_ms = to_epoch_ms(project.updated_at or datetime.utcnow())
        created_ms = to_epoch_ms(project.created_at or datetime.utcnow())
        with self._lock:
            try:
                self._begin_immediate()
                self._conn.execute(
                    """INSERT INTO valtry_projects (id, name, status, settings_json, created_at_ms, updated_at_ms)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT(id) DO UPDATE SET
                           name = excluded.name,
                           status = excluded.status,
                           settings_json = excluded.settings_json,
                           updated_at_ms = excluded.updated_at_ms""",
                    (
                        project.id,
                        project.name,
                        project.status,
                        json.dumps(project.settings, default=str),
                        created_ms,
                        now_ms,
                    ),
                )
                self._conn.execute("COMMIT")
            except sqlite3.Error as exc:
                self._conn.execute("ROLLBACK")
                raise StorageError("Failed to save project.") from exc

    def get_project(self, project_id: str) -> Optional[ProjectConfig]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM valtry_projects WHERE id = ?",
                (project_id,),
            ).fetchone()
        if row is None:
            return None
        return ProjectConfig(
            id=row["id"],
            name=row["name"],
            status=row["status"],
            settings=json.loads(row["settings_json"] or "{}"),
            created_at=from_epoch_ms(row["created_at_ms"]),
            updated_at=from_epoch_ms(row["updated_at_ms"]),
        )

    def list_projects(self) -> Sequence[ProjectConfig]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM valtry_projects ORDER BY id ASC"
            ).fetchall()
        return [
            ProjectConfig(
                id=r["id"],
                name=r["name"],
                status=r["status"],
                settings=json.loads(r["settings_json"] or "{}"),
                created_at=from_epoch_ms(r["created_at_ms"]),
                updated_at=from_epoch_ms(r["updated_at_ms"]),
            )
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class AsyncSQLiteStore(AsyncOTPStore, AsyncRateLimitStore, AsyncAuditStore, AsyncProjectStore):
    """Non-blocking async SQLite store wrapping SQLiteStore via asyncio.to_thread."""

    def __init__(
        self,
        database_url: str = "sqlite:///valtry.db",
        *,
        busy_timeout_ms: int = 5000,
        auto_initialize: bool = True,
    ) -> None:
        self._sync = SQLiteStore(
            database_url,
            busy_timeout_ms=busy_timeout_ms,
            auto_initialize=auto_initialize,
        )

    @property
    def capabilities(self) -> StorageCapabilities:
        return StorageCapabilities(
            atomic_verify=True,
            transactional_rate_limit=True,
            dialect="sqlite",
            supports_row_locking=False,
            supports_async=True,
        )

    async def initialize(self) -> None:
        await asyncio.to_thread(self._sync.initialize)

    async def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None:
        await asyncio.to_thread(self._sync.save_otp, record, invalidate_previous=invalidate_previous)

    async def get_latest_active_otp(
        self, *, project_id: str, email_hash: str, purpose: str
    ) -> Optional[OTPRecord]:
        return await asyncio.to_thread(
            self._sync.get_latest_active_otp,
            project_id=project_id,
            email_hash=email_hash,
            purpose=purpose,
        )

    async def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]:
        return await asyncio.to_thread(self._sync.get_otp_by_id, otp_id)

    async def invalidate_previous(
        self, *, project_id: str, email_hash: str, purpose: str, now: datetime
    ) -> int:
        return await asyncio.to_thread(
            self._sync.invalidate_previous,
            project_id=project_id,
            email_hash=email_hash,
            purpose=purpose,
            now=now,
        )

    async def atomic_verify_and_consume(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        candidate_hash_fn: Any,
        now: datetime,
    ) -> VerificationOutcome:
        return await asyncio.to_thread(
            self._sync.atomic_verify_and_consume,
            project_id=project_id,
            email_hash=email_hash,
            purpose=purpose,
            candidate_hash_fn=candidate_hash_fn,
            now=now,
        )

    async def cleanup_expired(
        self, *, now: datetime, retention_days: int = 30
    ) -> CleanupResult:
        return await asyncio.to_thread(
            self._sync.cleanup_expired, now=now, retention_days=retention_days
        )

    async def check_and_record(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> RateLimitResult:
        return await asyncio.to_thread(
            self._sync.check_and_record,
            bucket=bucket,
            key_hash=key_hash,
            limit=limit,
            window_seconds=window_seconds,
            now=now,
        )

    async def get_count(
        self,
        *,
        bucket: str,
        key_hash: str,
        window_seconds: int,
        now: datetime,
    ) -> int:
        return await asyncio.to_thread(
            self._sync.get_count,
            bucket=bucket,
            key_hash=key_hash,
            window_seconds=window_seconds,
            now=now,
        )

    async def record_event(self, event: AuditEvent) -> None:
        await asyncio.to_thread(self._sync.record_event, event)

    async def list_events(
        self,
        *,
        project_id: Optional[str] = None,
        action: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        return await asyncio.to_thread(
            self._sync.list_events, project_id=project_id, action=action, limit=limit
        )

    async def save_project(self, project: ProjectConfig) -> None:
        await asyncio.to_thread(self._sync.save_project, project)

    async def get_project(self, project_id: str) -> Optional[ProjectConfig]:
        return await asyncio.to_thread(self._sync.get_project, project_id)

    async def list_projects(self) -> Sequence[ProjectConfig]:
        return await asyncio.to_thread(self._sync.list_projects)

    async def close(self) -> None:
        await asyncio.to_thread(self._sync.close)
