"""Shared SQL dialect metadata, schema DDL, and locking clause helpers."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List


def to_epoch_ms(dt: datetime) -> int:
    """Convert a datetime (UTC assumed if naive) to integer epoch milliseconds."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return int(dt.timestamp() * 1000)


def from_epoch_ms(ms: int) -> datetime:
    """Convert integer epoch milliseconds to a timezone-aware UTC datetime."""
    return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)


def select_latest_active_sql(dialect: str, *, for_update: bool = False) -> str:
    """Return dialect-specific SELECT for the latest pending OTP with locking."""
    if dialect == "mssql":
        lock_hint = " WITH (UPDLOCK, ROWLOCK)" if for_update else ""
        return (
            f"SELECT TOP (1) id, project_id, email_hash, purpose, otp_hash, otp_length, "
            f"generation, attempts, max_attempts, resend_count, max_resends, status, "
            f"requester_ip_hash, expires_at_ms, max_lifetime_at_ms, last_sent_at_ms, "
            f"verified_at_ms, created_at_ms, updated_at_ms "
            f"FROM valtry_otp_records{lock_hint} "
            f"WHERE project_id = :project_id AND email_hash = :email_hash "
            f"AND purpose = :purpose AND status = 'pending' "
            f"ORDER BY created_at_ms DESC, generation DESC"
        )
    lock_clause = " FOR UPDATE" if (for_update and dialect in {"postgresql", "mysql", "mariadb"}) else ""
    return (
        f"SELECT id, project_id, email_hash, purpose, otp_hash, otp_length, "
        f"generation, attempts, max_attempts, resend_count, max_resends, status, "
        f"requester_ip_hash, expires_at_ms, max_lifetime_at_ms, last_sent_at_ms, "
        f"verified_at_ms, created_at_ms, updated_at_ms "
        f"FROM valtry_otp_records "
        f"WHERE project_id = :project_id AND email_hash = :email_hash "
        f"AND purpose = :purpose AND status = 'pending' "
        f"ORDER BY created_at_ms DESC, generation DESC "
        f"LIMIT 1{lock_clause}"
    )


def select_latest_any_sql(dialect: str, *, for_update: bool = False) -> str:
    """Return dialect-specific SELECT for the most recent OTP of any status."""
    if dialect == "mssql":
        lock_hint = " WITH (UPDLOCK, ROWLOCK)" if for_update else ""
        return (
            f"SELECT TOP (1) id, project_id, email_hash, purpose, otp_hash, otp_length, "
            f"generation, attempts, max_attempts, resend_count, max_resends, status, "
            f"requester_ip_hash, expires_at_ms, max_lifetime_at_ms, last_sent_at_ms, "
            f"verified_at_ms, created_at_ms, updated_at_ms "
            f"FROM valtry_otp_records{lock_hint} "
            f"WHERE project_id = :project_id AND email_hash = :email_hash "
            f"AND purpose = :purpose "
            f"ORDER BY created_at_ms DESC, generation DESC"
        )
    lock_clause = " FOR UPDATE" if (for_update and dialect in {"postgresql", "mysql", "mariadb"}) else ""
    return (
        f"SELECT id, project_id, email_hash, purpose, otp_hash, otp_length, "
        f"generation, attempts, max_attempts, resend_count, max_resends, status, "
        f"requester_ip_hash, expires_at_ms, max_lifetime_at_ms, last_sent_at_ms, "
        f"verified_at_ms, created_at_ms, updated_at_ms "
        f"FROM valtry_otp_records "
        f"WHERE project_id = :project_id AND email_hash = :email_hash "
        f"AND purpose = :purpose "
        f"ORDER BY created_at_ms DESC, generation DESC "
        f"LIMIT 1{lock_clause}"
    )


def schema_statements_for_dialect(dialect: str) -> List[str]:
    """Return portable idempotent DDL statements for the given SQL dialect."""
    if dialect == "postgresql":
        return [
            """CREATE TABLE IF NOT EXISTS valtry_projects (
                id VARCHAR(128) PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'active',
                settings_json TEXT NOT NULL DEFAULT '{}',
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            )""",
            """CREATE TABLE IF NOT EXISTS valtry_otp_records (
                id VARCHAR(128) PRIMARY KEY,
                project_id VARCHAR(128) NOT NULL,
                email_hash VARCHAR(128) NOT NULL,
                purpose VARCHAR(64) NOT NULL,
                otp_hash VARCHAR(128) NOT NULL,
                otp_length INTEGER NOT NULL,
                generation INTEGER NOT NULL DEFAULT 1,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL,
                resend_count INTEGER NOT NULL DEFAULT 0,
                max_resends INTEGER NOT NULL DEFAULT 3,
                status VARCHAR(32) NOT NULL DEFAULT 'pending',
                requester_ip_hash VARCHAR(128),
                expires_at_ms BIGINT NOT NULL,
                max_lifetime_at_ms BIGINT NOT NULL,
                last_sent_at_ms BIGINT NOT NULL,
                verified_at_ms BIGINT,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_valtry_otp_lookup ON valtry_otp_records (project_id, email_hash, purpose, status, created_at_ms)",
            "CREATE INDEX IF NOT EXISTS idx_valtry_otp_expires ON valtry_otp_records (status, expires_at_ms)",
            """CREATE TABLE IF NOT EXISTS valtry_rate_limit_events (
                id BIGSERIAL PRIMARY KEY,
                bucket VARCHAR(128) NOT NULL,
                key_hash VARCHAR(128) NOT NULL,
                created_at_ms BIGINT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_valtry_rl_lookup ON valtry_rate_limit_events (bucket, key_hash, created_at_ms)",
            """CREATE TABLE IF NOT EXISTS valtry_audit_events (
                id VARCHAR(128) PRIMARY KEY,
                project_id VARCHAR(128) NOT NULL,
                actor_type VARCHAR(32) NOT NULL,
                actor_id VARCHAR(128) NOT NULL,
                action VARCHAR(128) NOT NULL,
                target_type VARCHAR(64),
                target_id VARCHAR(128),
                ip_hash VARCHAR(128),
                metadata_json TEXT NOT NULL DEFAULT '{}',
                created_at_ms BIGINT NOT NULL
            )""",
            "CREATE INDEX IF NOT EXISTS idx_valtry_audit_created ON valtry_audit_events (project_id, created_at_ms)",
        ]

    if dialect in {"mysql", "mariadb"}:
        return [
            """CREATE TABLE IF NOT EXISTS valtry_projects (
                id VARCHAR(128) PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL DEFAULT 'active',
                settings_json LONGTEXT NOT NULL,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            ) ENGINE=InnoDB""",
            """CREATE TABLE IF NOT EXISTS valtry_otp_records (
                id VARCHAR(128) PRIMARY KEY,
                project_id VARCHAR(128) NOT NULL,
                email_hash VARCHAR(128) NOT NULL,
                purpose VARCHAR(64) NOT NULL,
                otp_hash VARCHAR(128) NOT NULL,
                otp_length INT NOT NULL,
                generation INT NOT NULL DEFAULT 1,
                attempts INT NOT NULL DEFAULT 0,
                max_attempts INT NOT NULL,
                resend_count INT NOT NULL DEFAULT 0,
                max_resends INT NOT NULL DEFAULT 3,
                status VARCHAR(32) NOT NULL DEFAULT 'pending',
                requester_ip_hash VARCHAR(128),
                expires_at_ms BIGINT NOT NULL,
                max_lifetime_at_ms BIGINT NOT NULL,
                last_sent_at_ms BIGINT NOT NULL,
                verified_at_ms BIGINT,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL,
                INDEX idx_valtry_otp_lookup (project_id, email_hash, purpose, status, created_at_ms),
                INDEX idx_valtry_otp_expires (status, expires_at_ms)
            ) ENGINE=InnoDB""",
            """CREATE TABLE IF NOT EXISTS valtry_rate_limit_events (
                id BIGINT AUTO_INCREMENT PRIMARY KEY,
                bucket VARCHAR(128) NOT NULL,
                key_hash VARCHAR(128) NOT NULL,
                created_at_ms BIGINT NOT NULL,
                INDEX idx_valtry_rl_lookup (bucket, key_hash, created_at_ms)
            ) ENGINE=InnoDB""",
            """CREATE TABLE IF NOT EXISTS valtry_audit_events (
                id VARCHAR(128) PRIMARY KEY,
                project_id VARCHAR(128) NOT NULL,
                actor_type VARCHAR(32) NOT NULL,
                actor_id VARCHAR(128) NOT NULL,
                action VARCHAR(128) NOT NULL,
                target_type VARCHAR(64),
                target_id VARCHAR(128),
                ip_hash VARCHAR(128),
                metadata_json LONGTEXT NOT NULL,
                created_at_ms BIGINT NOT NULL,
                INDEX idx_valtry_audit_created (project_id, created_at_ms)
            ) ENGINE=InnoDB""",
        ]

    if dialect == "mssql":
        return [
            """IF OBJECT_ID('valtry_projects', 'U') IS NULL
            CREATE TABLE valtry_projects (
                id NVARCHAR(128) PRIMARY KEY,
                name NVARCHAR(255) NOT NULL,
                status NVARCHAR(32) NOT NULL DEFAULT 'active',
                settings_json NVARCHAR(MAX) NOT NULL DEFAULT '{}',
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            )""",
            """IF OBJECT_ID('valtry_otp_records', 'U') IS NULL
            CREATE TABLE valtry_otp_records (
                id NVARCHAR(128) PRIMARY KEY,
                project_id NVARCHAR(128) NOT NULL,
                email_hash NVARCHAR(128) NOT NULL,
                purpose NVARCHAR(64) NOT NULL,
                otp_hash NVARCHAR(128) NOT NULL,
                otp_length INT NOT NULL,
                generation INT NOT NULL DEFAULT 1,
                attempts INT NOT NULL DEFAULT 0,
                max_attempts INT NOT NULL,
                resend_count INT NOT NULL DEFAULT 0,
                max_resends INT NOT NULL DEFAULT 3,
                status NVARCHAR(32) NOT NULL DEFAULT 'pending',
                requester_ip_hash NVARCHAR(128) NULL,
                expires_at_ms BIGINT NOT NULL,
                max_lifetime_at_ms BIGINT NOT NULL,
                last_sent_at_ms BIGINT NOT NULL,
                verified_at_ms BIGINT NULL,
                created_at_ms BIGINT NOT NULL,
                updated_at_ms BIGINT NOT NULL
            )""",
            """IF OBJECT_ID('valtry_rate_limit_events', 'U') IS NULL
            CREATE TABLE valtry_rate_limit_events (
                id BIGINT IDENTITY(1,1) PRIMARY KEY,
                bucket NVARCHAR(128) NOT NULL,
                key_hash NVARCHAR(128) NOT NULL,
                created_at_ms BIGINT NOT NULL
            )""",
            """IF OBJECT_ID('valtry_audit_events', 'U') IS NULL
            CREATE TABLE valtry_audit_events (
                id NVARCHAR(128) PRIMARY KEY,
                project_id NVARCHAR(128) NOT NULL,
                actor_type NVARCHAR(32) NOT NULL,
                actor_id NVARCHAR(128) NOT NULL,
                action NVARCHAR(128) NOT NULL,
                target_type NVARCHAR(64) NULL,
                target_id NVARCHAR(128) NULL,
                ip_hash NVARCHAR(128) NULL,
                metadata_json NVARCHAR(MAX) NOT NULL DEFAULT '{}',
                created_at_ms BIGINT NOT NULL
            )""",
        ]

    # SQLite default
    return [
        """CREATE TABLE IF NOT EXISTS valtry_projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
            settings_json TEXT NOT NULL DEFAULT '{}',
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS valtry_otp_records (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            email_hash TEXT NOT NULL,
            purpose TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            otp_length INTEGER NOT NULL,
            generation INTEGER NOT NULL DEFAULT 1,
            attempts INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL,
            resend_count INTEGER NOT NULL DEFAULT 0,
            max_resends INTEGER NOT NULL DEFAULT 3,
            status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'expired', 'exhausted', 'superseded')),
            requester_ip_hash TEXT,
            expires_at_ms INTEGER NOT NULL,
            max_lifetime_at_ms INTEGER NOT NULL,
            last_sent_at_ms INTEGER NOT NULL,
            verified_at_ms INTEGER,
            created_at_ms INTEGER NOT NULL,
            updated_at_ms INTEGER NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_valtry_otp_lookup ON valtry_otp_records (project_id, email_hash, purpose, status, created_at_ms DESC)",
        "CREATE INDEX IF NOT EXISTS idx_valtry_otp_expires ON valtry_otp_records (status, expires_at_ms)",
        """CREATE TABLE IF NOT EXISTS valtry_rate_limit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bucket TEXT NOT NULL,
            key_hash TEXT NOT NULL,
            created_at_ms INTEGER NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_valtry_rl_lookup ON valtry_rate_limit_events (bucket, key_hash, created_at_ms)",
        """CREATE TABLE IF NOT EXISTS valtry_audit_events (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            actor_type TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            action TEXT NOT NULL,
            target_type TEXT,
            target_id TEXT,
            ip_hash TEXT,
            metadata_json TEXT NOT NULL DEFAULT '{}',
            created_at_ms INTEGER NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_valtry_audit_created ON valtry_audit_events (project_id, created_at_ms DESC)",
        """CREATE TABLE IF NOT EXISTS valtry_schema_migrations (
            version TEXT PRIMARY KEY,
            applied_at_ms INTEGER NOT NULL
        )""",
    ]
