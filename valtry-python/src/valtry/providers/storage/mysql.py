"""EXPERIMENTAL (not live-tested): MySQL SQL storage adapters (requires `pip install valtry[mysql]`).

Uses InnoDB transactions with `SELECT ... FOR UPDATE` row-level locking.
Compatible with local MySQL, AWS RDS MySQL, Azure Database for MySQL,
Google Cloud SQL MySQL, PlanetScale, Railway, and similar platforms.
"""

from __future__ import annotations

from typing import Any, Optional

from valtry.config import PoolConfig
from valtry.providers.storage._sqlalchemy_base import (
    AsyncSQLAlchemyStoreBase,
    SQLAlchemyStoreBase,
)


def _normalize_mysql_url(database_url: str, *, async_driver: bool = False) -> str:
    if async_driver and database_url.startswith("mysql://"):
        return "mysql+aiomysql://" + database_url[len("mysql://") :]
    if not async_driver and database_url.startswith("mysql://"):
        return "mysql+pymysql://" + database_url[len("mysql://") :]
    return database_url


class MySQLStore(SQLAlchemyStoreBase):
    """Synchronous MySQL adapter (InnoDB + FOR UPDATE)."""

    dialect_name = "mysql"
    install_extra = "mysql"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        auto_initialize: bool = True,
        engine: Any = None,
    ) -> None:
        super().__init__(
            _normalize_mysql_url(database_url, async_driver=False),
            pool_config=pool_config,
            auto_initialize=auto_initialize,
            engine=engine,
        )


class AsyncMySQLStore(AsyncSQLAlchemyStoreBase):
    """Asynchronous MySQL adapter (aiomysql + InnoDB FOR UPDATE)."""

    dialect_name = "mysql"

    def __init__(
        self,
        database_url: str,
        *,
        pool_config: Optional[PoolConfig] = None,
        engine: Any = None,
    ) -> None:
        super().__init__(
            _normalize_mysql_url(database_url, async_driver=True),
            pool_config=pool_config,
            engine=engine,
        )
