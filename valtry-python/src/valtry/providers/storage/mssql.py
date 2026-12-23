"""EXPERIMENTAL (not live-tested): Microsoft SQL Server storage adapters (requires `pip install valtry[mssql]`).

Uses transactional `WITH (UPDLOCK, ROWLOCK)` locking hints to prevent
concurrent OTP verification race conditions.
"""

from __future__ import annotations

from typing import Any, Optional

from valtry.config import PoolConfig
from valtry.providers.storage._sqlalchemy_base import (
    AsyncSQLAlchemyStoreBase,
    SQLAlchemyStoreBase,
)


class MSSQLStore(SQLAlchemyStoreBase):
    """Synchronous Microsoft SQL Server adapter (UPDLOCK, ROWLOCK)."""

    dialect_name = "mssql"
    install_extra = "mssql"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        auto_initialize: bool = True,
        engine: Any = None,
    ) -> None:
        super().__init__(
            database_url,
            pool_config=pool_config,
            auto_initialize=auto_initialize,
            engine=engine,
        )


class AsyncMSSQLStore(AsyncSQLAlchemyStoreBase):
    """Asynchronous Microsoft SQL Server adapter (UPDLOCK, ROWLOCK)."""

    dialect_name = "mssql"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        engine: Any = None,
    ) -> None:
        super().__init__(
            database_url,
            pool_config=pool_config,
            engine=engine,
        )
