"""Shared SQLAlchemy-backed sync/async SQL storage base for PostgreSQL, MySQL, MariaDB, and MSSQL.

Uses dialect-specific locking clauses from `_sql_dialect.py`:
- PostgreSQL: `SELECT ... FOR UPDATE` inside a transaction.
- MySQL / MariaDB: InnoDB `SELECT ... FOR UPDATE` inside a transaction.
- MSSQL: `WITH (UPDLOCK, ROWLOCK)` inside a transaction.

SQLAlchemy is imported lazily so core `valtry` installs remain zero-dependency.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from typing import Any, List, Mapping, Optional, Sequence

from valtry.config import PoolConfig
from valtry.core.security import constant_time_equals
from valtry.exceptions import ConfigurationError, StorageConnectionError, StorageError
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
    select_latest_active_sql,
    select_latest_any_sql,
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
from valtry.utils.validation import redact_database_url


def _import_sqlalchemy():
    try:
        import sqlalchemy  # type: ignore[import-untyped]
        return sqlalchemy
    except ImportError as exc:
        raise ConfigurationError(
            "SQLAlchemy is required for this SQL adapter. "
            "Install the appropriate extra (e.g. pip install valtry[postgres] or valtry[mysql])."
        ) from exc


def _mapping_to_otp(row: Mapping[str, Any]) -> OTPRecord:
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


class SQLAlchemyStoreBase(OTPStore, RateLimitStore, AuditStore, ProjectStore):
    """Base sync SQL adapter powered by SQLAlchemy Core and parameterized SQL."""

    dialect_name: str = "generic_sql"
    install_extra: str = "sqlalchemy"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        auto_initialize: bool = True,
        engine: Any = None,
    ) -> None:
        sa = _import_sqlalchemy()
        self._sa = sa
        self._redacted_url = redact_database_url(database_url)
        pool = pool_config or PoolConfig()

        if engine is not None:
            self._engine = engine
        else:
            if not database_url:
                raise ConfigurationError("database_url is required.")
            try:
                self._engine = sa.create_engine(
                    database_url,
                    pool_size=pool.pool_size,
                    max_overflow=pool.max_overflow,
                    pool_timeout=pool.pool_timeout_seconds,
                    pool_recycle=pool.pool_recycle_seconds,
                    pool_pre_ping=pool.pool_pre_ping,
                    future=True,
                )
            except Exception as exc:
                raise StorageConnectionError(
                    f"Failed to create SQL engine for {self._redacted_url}."
                ) from exc

        if auto_initialize:
            self.initialize()

    def __repr__(self) -> str:
        return f"{self.__class__.__name__}(database_url={self._redacted_url!r})"

    @property
    def capabilities(self) -> StorageCapabilities:
        return StorageCapabilities(
            atomic_verify=True,
            transactional_rate_limit=True,
            dialect=self.dialect_name,
            supports_row_locking=self.dialect_name in {"postgresql", "mysql", "mariadb", "mssql"},
            supports_async=False,
        )

    def initialize(self) -> None:
        text = self._sa.text
        try:
            with self._engine.begin() as conn:
                for stmt in schema_statements_for_dialect(self.dialect_name):
                    conn.execute(text(stmt))
        except Exception as exc:
            raise StorageError(f"Failed to initialize {self.dialect_name} schema.") from exc

    def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None:
        text = self._sa.text
        now_ms = to_epoch_ms(record.updated_at)
        try:
            with self._engine.begin() as conn:
                if invalidate_previous:
                    conn.execute(
                        text(
                            "UPDATE valtry_otp_records SET status = 'superseded', updated_at_ms = :now_ms "
                            "WHERE project_id = :project_id AND email_hash = :email_hash "
                            "AND purpose = :purpose AND status = 'pending'"
                        ),
                        {
                            "now_ms": now_ms,
                            "project_id": record.project_id,
                            "email_hash": record.email_hash,
                            "purpose": record.purpose,
                        },
                    )
                conn.execute(
                    text(
                        "INSERT INTO valtry_otp_records ("
                        "id, project_id, email_hash, purpose, otp_hash, otp_length, "
                        "generation, attempts, max_attempts, resend_count, max_resends, "
                        "status, requester_ip_hash, expires_at_ms, max_lifetime_at_ms, "
                        "last_sent_at_ms, verified_at_ms, created_at_ms, updated_at_ms"
                        ") VALUES ("
                        ":id, :project_id, :email_hash, :purpose, :otp_hash, :otp_length, "
                        ":generation, :attempts, :max_attempts, :resend_count, :max_resends, "
                        ":status, :requester_ip_hash, :expires_at_ms, :max_lifetime_at_ms, "
                        ":last_sent_at_ms, :verified_at_ms, :created_at_ms, :updated_at_ms)"
                    ),
                    {
                        "id": record.id,
                        "project_id": record.project_id,
                        "email_hash": record.email_hash,
                        "purpose": record.purpose,
                        "otp_hash": record.otp_hash,
                        "otp_length": record.otp_length,
                        "generation": record.generation,
                        "attempts": record.attempts,
                        "max_attempts": record.max_attempts,
                        "resend_count": record.resend_count,
                        "max_resends": record.max_resends,
                        "status": record.status.value,
                        "requester_ip_hash": record.requester_ip_hash,
                        "expires_at_ms": to_epoch_ms(record.expires_at),
                        "max_lifetime_at_ms": to_epoch_ms(record.max_lifetime_at),
                        "last_sent_at_ms": to_epoch_ms(record.last_sent_at),
                        "verified_at_ms": to_epoch_ms(record.verified_at) if record.verified_at else None,
                        "created_at_ms": to_epoch_ms(record.created_at),
                        "updated_at_ms": now_ms,
                    },
                )
        except Exception as exc:
            raise StorageError("Failed to save OTP record.") from exc

    def get_latest_active_otp(
        self, *, project_id: str, email_hash: str, purpose: str
    ) -> Optional[OTPRecord]:
        sql = select_latest_active_sql(self.dialect_name, for_update=False)
        with self._engine.connect() as conn:
            row = conn.execute(
                self._sa.text(sql),
                {"project_id": project_id, "email_hash": email_hash, "purpose": purpose},
            ).mappings().first()
            return _mapping_to_otp(row) if row else None

    def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]:
        with self._engine.connect() as conn:
            row = conn.execute(
                self._sa.text("SELECT * FROM valtry_otp_records WHERE id = :id"),
                {"id": otp_id},
            ).mappings().first()
            return _mapping_to_otp(row) if row else None

    def invalidate_previous(
        self, *, project_id: str, email_hash: str, purpose: str, now: datetime
    ) -> int:
        with self._engine.begin() as conn:
            res = conn.execute(
                self._sa.text(
                    "UPDATE valtry_otp_records SET status = 'superseded', updated_at_ms = :now_ms "
                    "WHERE project_id = :project_id AND email_hash = :email_hash "
                    "AND purpose = :purpose AND status = 'pending'"
                ),
                {
                    "now_ms": to_epoch_ms(now),
                    "project_id": project_id,
                    "email_hash": email_hash,
                    "purpose": purpose,
                },
            )
            return int(res.rowcount or 0)

    def atomic_verify_and_consume(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        candidate_hash_fn: Any,
        now: datetime,
    ) -> VerificationOutcome:
        text = self._sa.text
        now_ms = to_epoch_ms(now)
        active_sql = select_latest_active_sql(self.dialect_name, for_update=True)
        any_sql = select_latest_any_sql(self.dialect_name, for_update=False)
        params = {"project_id": project_id, "email_hash": email_hash, "purpose": purpose}

        try:
            with self._engine.begin() as conn:
                row = conn.execute(text(active_sql), params).mappings().first()
                if row is None:
                    last = conn.execute(text(any_sql), params).mappings().first()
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

                record = _mapping_to_otp(row)
                effective_expiry = min(row["expires_at_ms"], row["max_lifetime_at_ms"])
                if now_ms >= effective_expiry:
                    conn.execute(
                        text("UPDATE valtry_otp_records SET status = 'expired', updated_at_ms = :now_ms WHERE id = :id"),
                        {"now_ms": now_ms, "id": record.id},
                    )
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
                    conn.execute(
                        text("UPDATE valtry_otp_records SET status = 'exhausted', updated_at_ms = :now_ms WHERE id = :id"),
                        {"now_ms": now_ms, "id": record.id},
                    )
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
                    res = conn.execute(
                        text(
                            "UPDATE valtry_otp_records "
                            "SET status = 'verified', verified_at_ms = :now_ms, updated_at_ms = :now_ms "
                            "WHERE id = :id AND status = 'pending'"
                        ),
                        {"now_ms": now_ms, "id": record.id},
                    )
                    if res.rowcount != 1:
                        return VerificationOutcome(
                            verified=False,
                            status=OTPStatus.VERIFIED,
                            reason=VerificationFailureReason.ALREADY_USED,
                            otp_id=record.id,
                            generation=record.generation,
                        )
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
                conn.execute(
                    text(
                        "UPDATE valtry_otp_records SET attempts = :attempts, status = :status, "
                        "updated_at_ms = :now_ms WHERE id = :id AND status = 'pending'"
                    ),
                    {
                        "attempts": new_attempts,
                        "status": new_status.value,
                        "now_ms": now_ms,
                        "id": record.id,
                    },
                )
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
        except Exception as exc:
            raise StorageError("Failed during atomic OTP verification.") from exc

    def cleanup_expired(self, *, now: datetime, retention_days: int = 30) -> CleanupResult:
        text = self._sa.text
        now_ms = to_epoch_ms(now)
        cutoff_ms = to_epoch_ms(now - timedelta(days=retention_days))
        rl_cutoff_ms = to_epoch_ms(now - timedelta(days=2))
        with self._engine.begin() as conn:
            marked = conn.execute(
                text(
                    "UPDATE valtry_otp_records SET status = 'expired', updated_at_ms = :now_ms "
                    "WHERE status = 'pending' AND (expires_at_ms <= :now_ms OR max_lifetime_at_ms <= :now_ms)"
                ),
                {"now_ms": now_ms},
            ).rowcount or 0
            old_otps = conn.execute(
                text("DELETE FROM valtry_otp_records WHERE created_at_ms < :cutoff"),
                {"cutoff": cutoff_ms},
            ).rowcount or 0
            rl_del = conn.execute(
                text("DELETE FROM valtry_rate_limit_events WHERE created_at_ms < :cutoff"),
                {"cutoff": rl_cutoff_ms},
            ).rowcount or 0
            audit_del = conn.execute(
                text("DELETE FROM valtry_audit_events WHERE created_at_ms < :cutoff"),
                {"cutoff": cutoff_ms},
            ).rowcount or 0
        return CleanupResult(
            expired_otps_marked=int(marked),
            old_otps_deleted=int(old_otps),
            rate_limit_events_deleted=int(rl_del),
            audit_events_deleted=int(audit_del),
        )

    def check_and_record(
        self,
        *,
        bucket: str,
        key_hash: str,
        limit: int,
        window_seconds: int,
        now: datetime,
    ) -> RateLimitResult:
        text = self._sa.text
        now_ms = to_epoch_ms(now)
        window_start_ms = now_ms - (window_seconds * 1000)
        with self._engine.begin() as conn:
            row = conn.execute(
                text(
                    "SELECT COUNT(*) AS cnt, MIN(created_at_ms) AS oldest "
                    "FROM valtry_rate_limit_events "
                    "WHERE bucket = :bucket AND key_hash = :key_hash AND created_at_ms > :start_ms"
                ),
                {"bucket": bucket, "key_hash": key_hash, "start_ms": window_start_ms},
            ).mappings().first()
            count = int(row["cnt"]) if row else 0
            if count >= limit:
                oldest = int(row["oldest"]) if (row and row["oldest"] is not None) else now_ms
                retry_after = max(1, int(((oldest + window_seconds * 1000) - now_ms + 999) // 1000))
                return RateLimitResult(
                    allowed=False,
                    bucket=bucket,
                    current_count=count,
                    limit=limit,
                    retry_after_seconds=retry_after,
                )
            conn.execute(
                text(
                    "INSERT INTO valtry_rate_limit_events (bucket, key_hash, created_at_ms) "
                    "VALUES (:bucket, :key_hash, :now_ms)"
                ),
                {"bucket": bucket, "key_hash": key_hash, "now_ms": now_ms},
            )
            return RateLimitResult(
                allowed=True,
                bucket=bucket,
                current_count=count + 1,
                limit=limit,
            )

    def get_count(
        self, *, bucket: str, key_hash: str, window_seconds: int, now: datetime
    ) -> int:
        window_start_ms = to_epoch_ms(now) - (window_seconds * 1000)
        with self._engine.connect() as conn:
            row = conn.execute(
                self._sa.text(
                    "SELECT COUNT(*) AS cnt FROM valtry_rate_limit_events "
                    "WHERE bucket = :bucket AND key_hash = :key_hash AND created_at_ms > :start_ms"
                ),
                {"bucket": bucket, "key_hash": key_hash, "start_ms": window_start_ms},
            ).mappings().first()
            return int(row["cnt"]) if row else 0

    def record_event(self, event: AuditEvent) -> None:
        with self._engine.begin() as conn:
            conn.execute(
                self._sa.text(
                    "INSERT INTO valtry_audit_events ("
                    "id, project_id, actor_type, actor_id, action, target_type, target_id, "
                    "ip_hash, metadata_json, created_at_ms"
                    ") VALUES ("
                    ":id, :project_id, :actor_type, :actor_id, :action, :target_type, :target_id, "
                    ":ip_hash, :metadata_json, :created_at_ms)"
                ),
                {
                    "id": event.id,
                    "project_id": event.project_id,
                    "actor_type": event.actor_type,
                    "actor_id": event.actor_id,
                    "action": event.action,
                    "target_type": event.target_type,
                    "target_id": event.target_id,
                    "ip_hash": event.ip_hash,
                    "metadata_json": json.dumps(event.metadata, default=str),
                    "created_at_ms": to_epoch_ms(event.created_at),
                },
            )

    def list_events(
        self,
        *,
        project_id: Optional[str] = None,
        action: Optional[str] = None,
        limit: int = 100,
    ) -> List[AuditEvent]:
        clauses: List[str] = []
        params: dict[str, Any] = {"limit": int(limit)}
        if project_id is not None:
            clauses.append("project_id = :project_id")
            params["project_id"] = project_id
        if action is not None:
            clauses.append("action = :action")
            params["action"] = action
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM valtry_audit_events {where} ORDER BY created_at_ms DESC LIMIT :limit"
        with self._engine.connect() as conn:
            rows = conn.execute(self._sa.text(sql), params).mappings().all()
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

    def save_project(self, project: ProjectConfig) -> None:
        now_ms = to_epoch_ms(project.updated_at or datetime.utcnow())
        created_ms = to_epoch_ms(project.created_at or datetime.utcnow())
        params = {
            "id": project.id,
            "name": project.name,
            "status": project.status,
            "settings_json": json.dumps(project.settings, default=str),
            "created_at_ms": created_ms,
            "updated_at_ms": now_ms,
        }
        with self._engine.begin() as conn:
            existing = conn.execute(
                self._sa.text("SELECT id FROM valtry_projects WHERE id = :id"),
                {"id": project.id},
            ).first()
            if existing:
                conn.execute(
                    self._sa.text(
                        "UPDATE valtry_projects SET name = :name, status = :status, "
                        "settings_json = :settings_json, updated_at_ms = :updated_at_ms "
                        "WHERE id = :id"
                    ),
                    params,
                )
            else:
                conn.execute(
                    self._sa.text(
                        "INSERT INTO valtry_projects (id, name, status, settings_json, created_at_ms, updated_at_ms) "
                        "VALUES (:id, :name, :status, :settings_json, :created_at_ms, :updated_at_ms)"
                    ),
                    params,
                )

    def get_project(self, project_id: str) -> Optional[ProjectConfig]:
        with self._engine.connect() as conn:
            row = conn.execute(
                self._sa.text("SELECT * FROM valtry_projects WHERE id = :id"),
                {"id": project_id},
            ).mappings().first()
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
        with self._engine.connect() as conn:
            rows = conn.execute(
                self._sa.text("SELECT * FROM valtry_projects ORDER BY id ASC")
            ).mappings().all()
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
        self._engine.dispose()


class AsyncSQLAlchemyStoreBase(AsyncOTPStore, AsyncRateLimitStore, AsyncAuditStore, AsyncProjectStore):
    """Async SQLAlchemy base adapter using dialect-specific row locking."""

    dialect_name: str = "generic_sql"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        engine: Any = None,
    ) -> None:
        sa = _import_sqlalchemy()
        self._sa = sa
        self._redacted_url = redact_database_url(database_url)
        if engine is not None:
            self._engine = engine
        else:
            try:
                from sqlalchemy.ext.asyncio import create_async_engine  # type: ignore[import-untyped]
            except ImportError as exc:
                raise ConfigurationError(
                    "Async SQLAlchemy support is required. Install with: pip install valtry[postgres-async]"
                ) from exc
            pool = pool_config or PoolConfig()
            self._engine = create_async_engine(
                database_url,
                pool_size=pool.pool_size,
                max_overflow=pool.max_overflow,
                pool_timeout=pool.pool_timeout_seconds,
                pool_recycle=pool.pool_recycle_seconds,
                pool_pre_ping=pool.pool_pre_ping,
            )

    @property
    def capabilities(self) -> StorageCapabilities:
        return StorageCapabilities(
            atomic_verify=True,
            transactional_rate_limit=True,
            dialect=self.dialect_name,
            supports_row_locking=self.dialect_name in {"postgresql", "mysql", "mariadb", "mssql"},
            supports_async=True,
        )

    async def initialize(self) -> None:
        async with self._engine.begin() as conn:
            for stmt in schema_statements_for_dialect(self.dialect_name):
                await conn.execute(self._sa.text(stmt))

    async def save_otp(self, record: OTPRecord, *, invalidate_previous: bool = True) -> None:
        now_ms = to_epoch_ms(record.updated_at)
        async with self._engine.begin() as conn:
            if invalidate_previous:
                await conn.execute(
                    self._sa.text(
                        "UPDATE valtry_otp_records SET status = 'superseded', updated_at_ms = :now_ms "
                        "WHERE project_id = :project_id AND email_hash = :email_hash "
                        "AND purpose = :purpose AND status = 'pending'"
                    ),
                    {
                        "now_ms": now_ms,
                        "project_id": record.project_id,
                        "email_hash": record.email_hash,
                        "purpose": record.purpose,
                    },
                )
            await conn.execute(
                self._sa.text(
                    "INSERT INTO valtry_otp_records ("
                    "id, project_id, email_hash, purpose, otp_hash, otp_length, "
                    "generation, attempts, max_attempts, resend_count, max_resends, "
                    "status, requester_ip_hash, expires_at_ms, max_lifetime_at_ms, "
                    "last_sent_at_ms, verified_at_ms, created_at_ms, updated_at_ms"
                    ") VALUES ("
                    ":id, :project_id, :email_hash, :purpose, :otp_hash, :otp_length, "
                    ":generation, :attempts, :max_attempts, :resend_count, :max_resends, "
                    ":status, :requester_ip_hash, :expires_at_ms, :max_lifetime_at_ms, "
                    ":last_sent_at_ms, :verified_at_ms, :created_at_ms, :updated_at_ms)"
                ),
                {
                    "id": record.id,
                    "project_id": record.project_id,
                    "email_hash": record.email_hash,
                    "purpose": record.purpose,
                    "otp_hash": record.otp_hash,
                    "otp_length": record.otp_length,
                    "generation": record.generation,
                    "attempts": record.attempts,
                    "max_attempts": record.max_attempts,
                    "resend_count": record.resend_count,
                    "max_resends": record.max_resends,
                    "status": record.status.value,
                    "requester_ip_hash": record.requester_ip_hash,
                    "expires_at_ms": to_epoch_ms(record.expires_at),
                    "max_lifetime_at_ms": to_epoch_ms(record.max_lifetime_at),
                    "last_sent_at_ms": to_epoch_ms(record.last_sent_at),
                    "verified_at_ms": to_epoch_ms(record.verified_at) if record.verified_at else None,
                    "created_at_ms": to_epoch_ms(record.created_at),
                    "updated_at_ms": now_ms,
                },
            )

    async def get_latest_active_otp(
        self, *, project_id: str, email_hash: str, purpose: str
    ) -> Optional[OTPRecord]:
        sql = select_latest_active_sql(self.dialect_name, for_update=False)
        async with self._engine.connect() as conn:
            res = await conn.execute(
                self._sa.text(sql),
                {"project_id": project_id, "email_hash": email_hash, "purpose": purpose},
            )
            row = res.mappings().first()
            return _mapping_to_otp(row) if row else None

    async def get_otp_by_id(self, otp_id: str) -> Optional[OTPRecord]:
        async with self._engine.connect() as conn:
            res = await conn.execute(
                self._sa.text("SELECT * FROM valtry_otp_records WHERE id = :id"),
                {"id": otp_id},
            )
            row = res.mappings().first()
            return _mapping_to_otp(row) if row else None

    async def invalidate_previous(
        self, *, project_id: str, email_hash: str, purpose: str, now: datetime
    ) -> int:
        async with self._engine.begin() as conn:
            res = await conn.execute(
                self._sa.text(
                    "UPDATE valtry_otp_records SET status = 'superseded', updated_at_ms = :now_ms "
                    "WHERE project_id = :project_id AND email_hash = :email_hash "
                    "AND purpose = :purpose AND status = 'pending'"
                ),
                {
                    "now_ms": to_epoch_ms(now),
                    "project_id": project_id,
                    "email_hash": email_hash,
                    "purpose": purpose,
                },
            )
            return int(res.rowcount or 0)

    async def atomic_verify_and_consume(
        self,
        *,
        project_id: str,
        email_hash: str,
        purpose: str,
        candidate_hash_fn: Any,
        now: datetime,
    ) -> VerificationOutcome:
        text = self._sa.text
        now_ms = to_epoch_ms(now)
        active_sql = select_latest_active_sql(self.dialect_name, for_update=True)
        any_sql = select_latest_any_sql(self.dialect_name, for_update=False)
        params = {"project_id": project_id, "email_hash": email_hash, "purpose": purpose}

        async with self._engine.begin() as conn:
            row = (await conn.execute(text(active_sql), params)).mappings().first()
            if row is None:
                last = (await conn.execute(text(any_sql), params)).mappings().first()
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

            record = _mapping_to_otp(row)
            if now_ms >= min(row["expires_at_ms"], row["max_lifetime_at_ms"]):
                await conn.execute(
                    text("UPDATE valtry_otp_records SET status = 'expired', updated_at_ms = :now_ms WHERE id = :id"),
                    {"now_ms": now_ms, "id": record.id},
                )
                return VerificationOutcome(
                    verified=False,
                    status=OTPStatus.EXPIRED,
                    reason=VerificationFailureReason.EXPIRED,
                    attempts=record.attempts,
                    max_attempts=record.max_attempts,
                    otp_id=record.id,
                    generation=record.generation,
                )

            if constant_time_equals(record.otp_hash, candidate_hash_fn(record)):
                res = await conn.execute(
                    text(
                        "UPDATE valtry_otp_records SET status = 'verified', verified_at_ms = :now_ms, "
                        "updated_at_ms = :now_ms WHERE id = :id AND status = 'pending'"
                    ),
                    {"now_ms": now_ms, "id": record.id},
                )
                if res.rowcount != 1:
                    return VerificationOutcome(
                        verified=False,
                        status=OTPStatus.VERIFIED,
                        reason=VerificationFailureReason.ALREADY_USED,
                        otp_id=record.id,
                        generation=record.generation,
                    )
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
            await conn.execute(
                text(
                    "UPDATE valtry_otp_records SET attempts = :attempts, status = :status, "
                    "updated_at_ms = :now_ms WHERE id = :id AND status = 'pending'"
                ),
                {"attempts": new_attempts, "status": new_status.value, "now_ms": now_ms, "id": record.id},
            )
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

    async def cleanup_expired(self, *, now: datetime, retention_days: int = 30) -> CleanupResult:
        now_ms = to_epoch_ms(now)
        cutoff_ms = to_epoch_ms(now - timedelta(days=retention_days))
        rl_cutoff_ms = to_epoch_ms(now - timedelta(days=2))
        async with self._engine.begin() as conn:
            marked = (await conn.execute(
                self._sa.text(
                    "UPDATE valtry_otp_records SET status = 'expired', updated_at_ms = :now_ms "
                    "WHERE status = 'pending' AND (expires_at_ms <= :now_ms OR max_lifetime_at_ms <= :now_ms)"
                ),
                {"now_ms": now_ms},
            )).rowcount or 0
            old_otps = (await conn.execute(
                self._sa.text("DELETE FROM valtry_otp_records WHERE created_at_ms < :cutoff"),
                {"cutoff": cutoff_ms},
            )).rowcount or 0
            rl_del = (await conn.execute(
                self._sa.text("DELETE FROM valtry_rate_limit_events WHERE created_at_ms < :cutoff"),
                {"cutoff": rl_cutoff_ms},
            )).rowcount or 0
            audit_del = (await conn.execute(
                self._sa.text("DELETE FROM valtry_audit_events WHERE created_at_ms < :cutoff"),
                {"cutoff": cutoff_ms},
            )).rowcount or 0
        return CleanupResult(
            expired_otps_marked=int(marked),
            old_otps_deleted=int(old_otps),
            rate_limit_events_deleted=int(rl_del),
            audit_events_deleted=int(audit_del),
        )

    async def check_and_record(
        self, *, bucket: str, key_hash: str, limit: int, window_seconds: int, now: datetime
    ) -> RateLimitResult:
        now_ms = to_epoch_ms(now)
        window_start_ms = now_ms - (window_seconds * 1000)
        async with self._engine.begin() as conn:
            res = await conn.execute(
                self._sa.text(
                    "SELECT COUNT(*) AS cnt, MIN(created_at_ms) AS oldest "
                    "FROM valtry_rate_limit_events "
                    "WHERE bucket = :bucket AND key_hash = :key_hash AND created_at_ms > :start_ms"
                ),
                {"bucket": bucket, "key_hash": key_hash, "start_ms": window_start_ms},
            )
            row = res.mappings().first()
            count = int(row["cnt"]) if row else 0
            if count >= limit:
                oldest = int(row["oldest"]) if (row and row["oldest"] is not None) else now_ms
                retry_after = max(1, int(((oldest + window_seconds * 1000) - now_ms + 999) // 1000))
                return RateLimitResult(
                    allowed=False,
                    bucket=bucket,
                    current_count=count,
                    limit=limit,
                    retry_after_seconds=retry_after,
                )
            await conn.execute(
                self._sa.text(
                    "INSERT INTO valtry_rate_limit_events (bucket, key_hash, created_at_ms) "
                    "VALUES (:bucket, :key_hash, :now_ms)"
                ),
                {"bucket": bucket, "key_hash": key_hash, "now_ms": now_ms},
            )
            return RateLimitResult(
                allowed=True, bucket=bucket, current_count=count + 1, limit=limit
            )

    async def get_count(
        self, *, bucket: str, key_hash: str, window_seconds: int, now: datetime
    ) -> int:
        window_start_ms = to_epoch_ms(now) - (window_seconds * 1000)
        async with self._engine.connect() as conn:
            res = await conn.execute(
                self._sa.text(
                    "SELECT COUNT(*) AS cnt FROM valtry_rate_limit_events "
                    "WHERE bucket = :bucket AND key_hash = :key_hash AND created_at_ms > :start_ms"
                ),
                {"bucket": bucket, "key_hash": key_hash, "start_ms": window_start_ms},
            )
            row = res.mappings().first()
            return int(row["cnt"]) if row else 0

    async def record_event(self, event: AuditEvent) -> None:
        async with self._engine.begin() as conn:
            await conn.execute(
                self._sa.text(
                    "INSERT INTO valtry_audit_events ("
                    "id, project_id, actor_type, actor_id, action, target_type, target_id, "
                    "ip_hash, metadata_json, created_at_ms"
                    ") VALUES ("
                    ":id, :project_id, :actor_type, :actor_id, :action, :target_type, :target_id, "
                    ":ip_hash, :metadata_json, :created_at_ms)"
                ),
                {
                    "id": event.id,
                    "project_id": event.project_id,
                    "actor_type": event.actor_type,
                    "actor_id": event.actor_id,
                    "action": event.action,
                    "target_type": event.target_type,
                    "target_id": event.target_id,
                    "ip_hash": event.ip_hash,
                    "metadata_json": json.dumps(event.metadata, default=str),
                    "created_at_ms": to_epoch_ms(event.created_at),
                },
            )

    async def list_events(
        self, *, project_id: Optional[str] = None, action: Optional[str] = None, limit: int = 100
    ) -> List[AuditEvent]:
        clauses: List[str] = []
        params: dict[str, Any] = {"limit": int(limit)}
        if project_id is not None:
            clauses.append("project_id = :project_id")
            params["project_id"] = project_id
        if action is not None:
            clauses.append("action = :action")
            params["action"] = action
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM valtry_audit_events {where} ORDER BY created_at_ms DESC LIMIT :limit"
        async with self._engine.connect() as conn:
            rows = (await conn.execute(self._sa.text(sql), params)).mappings().all()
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

    async def save_project(self, project: ProjectConfig) -> None:
        now_ms = to_epoch_ms(project.updated_at or datetime.utcnow())
        created_ms = to_epoch_ms(project.created_at or datetime.utcnow())
        params = {
            "id": project.id,
            "name": project.name,
            "status": project.status,
            "settings_json": json.dumps(project.settings, default=str),
            "created_at_ms": created_ms,
            "updated_at_ms": now_ms,
        }
        async with self._engine.begin() as conn:
            existing = (await conn.execute(
                self._sa.text("SELECT id FROM valtry_projects WHERE id = :id"),
                {"id": project.id},
            )).first()
            if existing:
                await conn.execute(
                    self._sa.text(
                        "UPDATE valtry_projects SET name = :name, status = :status, "
                        "settings_json = :settings_json, updated_at_ms = :updated_at_ms WHERE id = :id"
                    ),
                    params,
                )
            else:
                await conn.execute(
                    self._sa.text(
                        "INSERT INTO valtry_projects (id, name, status, settings_json, created_at_ms, updated_at_ms) "
                        "VALUES (:id, :name, :status, :settings_json, :created_at_ms, :updated_at_ms)"
                    ),
                    params,
                )

    async def get_project(self, project_id: str) -> Optional[ProjectConfig]:
        async with self._engine.connect() as conn:
            row = (await conn.execute(
                self._sa.text("SELECT * FROM valtry_projects WHERE id = :id"),
                {"id": project_id},
            )).mappings().first()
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

    async def list_projects(self) -> Sequence[ProjectConfig]:
        async with self._engine.connect() as conn:
            rows = (await conn.execute(
                self._sa.text("SELECT * FROM valtry_projects ORDER BY id ASC")
            )).mappings().all()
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

    async def close(self) -> None:
        await self._engine.dispose()
