from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.db.models import Base


def _ensure_sqlite_parent_dir(database_url: str) -> None:
    url = make_url(database_url)
    if url.get_backend_name() != "sqlite":
        return
    db_path = url.database
    if not db_path or db_path == ":memory:" or db_path.startswith("file:"):
        return
    Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


def build_engine(database_url: str) -> AsyncEngine:
    _ensure_sqlite_parent_dir(database_url)
    url = make_url(database_url)
    is_sqlite = url.get_backend_name() == "sqlite"

    connect_args: dict[str, Any] = {}
    if is_sqlite:
        connect_args["timeout"] = 30.0

    engine = create_async_engine(
        database_url,
        echo=False,
        hide_parameters=True,
        future=True,
        connect_args=connect_args,
    )

    if is_sqlite:

        @event.listens_for(engine.sync_engine, "connect")
        def _set_sqlite_pragmas(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA journal_mode=WAL;")
                cursor.execute("PRAGMA synchronous=NORMAL;")
                cursor.execute("PRAGMA foreign_keys=ON;")
                cursor.execute("PRAGMA busy_timeout=5000;")
                cursor.execute("PRAGMA temp_store=MEMORY;")
            finally:
                cursor.close()

    return engine


class Database:
    def __init__(self, database_url: str) -> None:
        self.engine = build_engine(database_url)
        self.session_factory = async_sessionmaker(
            self.engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )

    async def init_schema(self) -> None:
        async with self.engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
            if conn.dialect.name == "sqlite":
                await _migrate_sqlite_accounts_columns(conn)
                await _migrate_sqlite_mcp_tokens_columns(conn)

    async def close(self) -> None:
        await self.engine.dispose()

    async def session(self) -> AsyncIterator[AsyncSession]:
        async with self.session_factory() as sess:
            yield sess


async def _migrate_sqlite_accounts_columns(conn: Any) -> None:
    rows = (await conn.execute(text("PRAGMA table_info(accounts)"))).all()
    existing = {row[1] for row in rows}
    if "email_hash" not in existing:
        await conn.execute(text("ALTER TABLE accounts ADD COLUMN email_hash VARCHAR(64)"))
    if "email_encrypted" not in existing:
        await conn.execute(text("ALTER TABLE accounts ADD COLUMN email_encrypted TEXT"))
    if "password_hash" not in existing:
        await conn.execute(text("ALTER TABLE accounts ADD COLUMN password_hash VARCHAR(255)"))
    await conn.execute(
        text("CREATE UNIQUE INDEX IF NOT EXISTS ix_accounts_email_hash ON accounts (email_hash)")
    )


async def _migrate_sqlite_mcp_tokens_columns(conn: Any) -> None:
    rows = (await conn.execute(text("PRAGMA table_info(mcp_tokens)"))).all()
    existing = {row[1] for row in rows}
    if "label" not in existing:
        await conn.execute(
            text("ALTER TABLE mcp_tokens ADD COLUMN label VARCHAR(80) NOT NULL DEFAULT 'Default'")
        )
    if "can_write_dashboard" not in existing:
        await conn.execute(
            text(
                "ALTER TABLE mcp_tokens ADD COLUMN can_write_dashboard INTEGER NOT NULL DEFAULT 0"
            )
        )
