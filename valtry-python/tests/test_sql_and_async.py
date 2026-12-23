"""SQLite storage, concurrency, dialect SQL, and sync/async consistency tests."""

from __future__ import annotations

import asyncio
import concurrent.futures
import os
import re
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from valtry import (
    AsyncValtry,
    DeliveryResult,
    DeliveryStatus,
    EmailMessage,
    OTPPolicy,
    Valtry,
    ValtryConfig,
)
from valtry.core.clock import FixedClock
from valtry.core.security import generate_secret_key
from valtry.exceptions import OTPAlreadyUsedError
from valtry.models import ProjectConfig
from valtry.providers.email.base import AsyncEmailProvider, EmailProvider
from valtry.providers.storage._sql_dialect import (
    schema_statements_for_dialect,
    select_latest_active_sql,
)
from valtry.providers.storage.postgres import _normalize_postgres_url
from valtry.providers.storage.mysql import _normalize_mysql_url
from valtry.providers.storage.sqlite import AsyncSQLiteStore, SQLiteStore


class _MemMailer(EmailProvider):
    name = "mem"

    def __init__(self) -> None:
        self.last_msg: EmailMessage | None = None

    def send(self, message: EmailMessage) -> DeliveryResult:
        self.last_msg = message
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)

    def code(self) -> str:
        assert self.last_msg is not None
        return re.search(r"\b(\d{6})\b", self.last_msg.text_body).group(1)  # type: ignore[union-attr]


class _AsyncMemMailer(AsyncEmailProvider):
    name = "async_mem"

    def __init__(self) -> None:
        self.last_msg: EmailMessage | None = None

    async def send(self, message: EmailMessage) -> DeliveryResult:
        self.last_msg = message
        return DeliveryResult(success=True, provider=self.name, status=DeliveryStatus.SENT)

    def code(self) -> str:
        assert self.last_msg is not None
        return re.search(r"\b(\d{6})\b", self.last_msg.text_body).group(1)  # type: ignore[union-attr]


class TestSQLiteAndConcurrency(unittest.TestCase):
    def test_file_backed_wal_and_project_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "valtry_test.db")
            store = SQLiteStore(f"sqlite:///{db_path}")
            try:
                self.assertTrue(store.capabilities.atomic_verify)
                self.assertEqual(store.capabilities.dialect, "sqlite")
                # Idempotent re-initialize
                store.initialize()

                now = datetime.now(timezone.utc)
                store.save_project(
                    ProjectConfig(id="app1", name="App One", settings={"ttl": 300}, created_at=now, updated_at=now)
                )
                loaded = store.get_project("app1")
                assert loaded is not None
                self.assertEqual(loaded.name, "App One")
                self.assertEqual(loaded.settings["ttl"], 300)
                self.assertEqual(len(store.list_projects()), 1)
            finally:
                store.close()

    def test_cleanup_expired_and_retention(self) -> None:
        clock = FixedClock()
        store = SQLiteStore(":memory:")
        mailer = _MemMailer()
        client = Valtry(
            email_provider=mailer,
            otp_store=store,
            config=ValtryConfig(
                secret_key=generate_secret_key(),
                otp_policy=OTPPolicy(ttl_seconds=60, resend_cooldown_seconds=0),
            ),
            clock=clock,
        )
        try:
            client.send_otp("clean@example.com")
            clock.advance(seconds=61)
            res = client.cleanup_expired(retention_days=30)
            self.assertEqual(res.expired_otps_marked, 1)

            clock.advance(days=31)
            res2 = client.cleanup_expired(retention_days=30)
            self.assertGreaterEqual(res2.old_otps_deleted, 1)
        finally:
            client.close()

    def test_concurrent_verify_only_one_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "concurrent.db")
            store = SQLiteStore(f"sqlite:///{db_path}")
            mailer = _MemMailer()
            client = Valtry(
                email_provider=mailer,
                otp_store=store,
                config=ValtryConfig(secret_key=generate_secret_key()),
            )
            try:
                client.send_otp("race@example.com")
                code = mailer.code()

                def attempt(_: int) -> bool:
                    try:
                        return client.verify_otp("race@example.com", code).verified
                    except OTPAlreadyUsedError:
                        return False

                with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                    outcomes = list(pool.map(attempt, range(10)))

                self.assertEqual(outcomes.count(True), 1)
                self.assertEqual(outcomes.count(False), 9)
            finally:
                client.close()

    def test_async_client_and_concurrent_verify(self) -> None:
        async def run() -> None:
            store = AsyncSQLiteStore(":memory:")
            mailer = _AsyncMemMailer()
            async with AsyncValtry(
                email_provider=mailer,
                otp_store=store,
                config=ValtryConfig(secret_key=generate_secret_key()),
            ) as client:
                sent = await client.send_otp("async@example.com")
                self.assertTrue(sent.success)
                code = mailer.code()

                async def attempt() -> bool:
                    try:
                        return (await client.verify_otp("async@example.com", code)).verified
                    except OTPAlreadyUsedError:
                        return False

                outcomes = await asyncio.gather(*[attempt() for _ in range(8)])
                self.assertEqual(outcomes.count(True), 1)
                self.assertEqual(outcomes.count(False), 7)

        asyncio.run(run())

    def test_async_send_otp_while_active_respects_max_resends(self) -> None:
        from valtry.exceptions import ResendLimitExceededError

        async def run() -> None:
            clock = FixedClock()
            store = AsyncSQLiteStore(":memory:")
            mailer = _AsyncMemMailer()
            async with AsyncValtry(
                email_provider=mailer,
                otp_store=store,
                config=ValtryConfig(
                    secret_key=generate_secret_key(),
                    otp_policy=OTPPolicy(ttl_seconds=120, resend_cooldown_seconds=10, max_resends=1),
                ),
                clock=clock,
            ) as client:
                r1 = await client.send_otp("async-limit@example.com")
                self.assertEqual(r1.resend_count, 0)
                clock.advance(seconds=11)
                r2 = await client.send_otp("async-limit@example.com")
                self.assertEqual(r2.resend_count, 1)
                clock.advance(seconds=11)
                with self.assertRaises(ResendLimitExceededError):
                    await client.send_otp("async-limit@example.com")

        asyncio.run(run())

    def test_sql_dialects_locking_and_url_normalization(self) -> None:
        self.assertIn("FOR UPDATE", select_latest_active_sql("postgresql", for_update=True))
        self.assertIn("FOR UPDATE", select_latest_active_sql("mysql", for_update=True))
        self.assertIn("FOR UPDATE", select_latest_active_sql("mariadb", for_update=True))
        self.assertIn("WITH (UPDLOCK, ROWLOCK)", select_latest_active_sql("mssql", for_update=True))

        for dialect in ("sqlite", "postgresql", "mysql", "mariadb", "mssql"):
            stmts = schema_statements_for_dialect(dialect)
            self.assertGreaterEqual(len(stmts), 4)

        self.assertTrue(
            _normalize_postgres_url("postgres://u:p@h/db").startswith("postgresql+psycopg://")
        )
        self.assertTrue(
            _normalize_postgres_url("postgresql://u:p@h/db", async_driver=True).startswith(
                "postgresql+asyncpg://"
            )
        )
        self.assertTrue(
            _normalize_mysql_url("mysql://u:p@h/db").startswith("mysql+pymysql://")
        )
        self.assertTrue(
            _normalize_mysql_url("mysql://u:p@h/db", async_driver=True).startswith(
                "mysql+aiomysql://"
            )
        )


if __name__ == "__main__":
    unittest.main()
