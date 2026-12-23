"""EXPERIMENTAL (not live-tested): PostgreSQL SQL storage adapters (requires `pip install valtry[postgres]`).

Uses transactional `SELECT ... FOR UPDATE` row-level locking to guarantee
atomic OTP verification and prevent concurrent replay races.
Compatible with local PostgreSQL, AWS RDS, Google Cloud SQL, Azure Database,
Supabase PostgreSQL, Neon PostgreSQL, Railway, and Render.
"""

from __future__ import annotations

from typing import Any, Optional

from valtry.config import PoolConfig
from valtry.providers.storage._sqlalchemy_base import (
    AsyncSQLAlchemyStoreBase,
    SQLAlchemyStoreBase,
)


def _normalize_postgres_url(database_url: str, *, async_driver: bool = False) -> str:
    if database_url.startswith("postgres://"):
        database_url = "postgresql://" + database_url[len("postgres://") :]
    if async_driver and database_url.startswith("postgresql://"):
        return "postgresql+asyncpg://" + database_url[len("postgresql://") :]
    if not async_driver and database_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + database_url[len("postgresql://") :]
    return database_url


class PostgreSQLStore(SQLAlchemyStoreBase):
    """Synchronous PostgreSQL adapter using row-level FOR UPDATE locking."""

    dialect_name = "postgresql"
    install_extra = "postgres"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        auto_initialize: bool = True,
        engine: Any = None,
    ) -> None:
        super().__init__(
            _normalize_postgres_url(database_url, async_driver=False),
            pool_config=pool_config,
            auto_initialize=auto_initialize,
            engine=engine,
        )


class AsyncPostgreSQLStore(AsyncSQLAlchemyStoreBase):
    """Asynchronous PostgreSQL adapter (asyncpg / psycopg) using FOR UPDATE locking."""

    dialect_name = "postgresql"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        engine: Any = None,
    ) -> None:
        super().__init__(
            _normalize_postgres_url(database_url, async_driver=True),
            pool_config=pool_config,
            engine=engine,
        )
