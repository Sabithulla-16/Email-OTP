"""EXPERIMENTAL (not live-tested): MariaDB SQL storage adapters (requires `pip install valtry[mariadb]`)."""

from __future__ import annotations

from typing import Any, Optional

from valtry.config import PoolConfig
from valtry.providers.storage._sqlalchemy_base import (
    AsyncSQLAlchemyStoreBase,
    SQLAlchemyStoreBase,
)


class MariaDBStore(SQLAlchemyStoreBase):
    """Synchronous MariaDB adapter (InnoDB + FOR UPDATE)."""

    dialect_name = "mariadb"
    install_extra = "mariadb"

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


class AsyncMariaDBStore(AsyncSQLAlchemyStoreBase):
    """Asynchronous MariaDB adapter (InnoDB + FOR UPDATE)."""

    dialect_name = "mariadb"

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
