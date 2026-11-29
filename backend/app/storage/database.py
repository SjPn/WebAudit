"""Async database engine and session management."""

from collections.abc import AsyncGenerator
from pathlib import Path

from sqlalchemy import event, inspect, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import get_settings
from app.storage.models import Base

settings = get_settings()


def _resolve_database_url(url: str) -> str:
    """Use a stable absolute path for SQLite (avoids duplicate DB files per cwd)."""
    if "sqlite" not in url:
        return url
    if url.startswith("sqlite+aiosqlite:///./") or url.startswith("sqlite:///./"):
        backend_dir = Path(__file__).resolve().parent.parent.parent
        db_file = backend_dir / "webaudit.db"
        return f"sqlite+aiosqlite:///{db_file.as_posix()}"
    return url


_db_url = _resolve_database_url(settings.database_url)

engine = create_async_engine(
    _db_url,
    echo=settings.debug,
    future=True,
)


@event.listens_for(engine.sync_engine, "connect")
def _set_sqlite_pragma(dbapi_conn, _connection_record) -> None:
    if "sqlite" in _db_url:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


def _migrate_sqlite_columns(sync_conn) -> None:
    if "sqlite" not in _db_url:
        return
    insp = inspect(sync_conn)
    if "scans" not in insp.get_table_names():
        return
    cols = {c["name"] for c in insp.get_columns("scans")}
    if "hidden" not in cols:
        sync_conn.execute(text("ALTER TABLE scans ADD COLUMN hidden BOOLEAN DEFAULT 0 NOT NULL"))
    if "deleted_at" not in cols:
        sync_conn.execute(text("ALTER TABLE scans ADD COLUMN deleted_at DATETIME"))
    if "targets" in insp.get_table_names():
        tcols = {c["name"] for c in insp.get_columns("targets")}
        for col, ddl in (
            ("client_name", "VARCHAR(255)"),
            ("environment", "VARCHAR(32)"),
            ("business_context", "TEXT"),
            ("scope_notes", "TEXT"),
            ("roe_restrictions", "TEXT"),
        ):
            if col not in tcols:
                sync_conn.execute(text(f"ALTER TABLE targets ADD COLUMN {col} {ddl}"))
    if "findings" in insp.get_table_names():
        fcols = {c["name"] for c in insp.get_columns("findings")}
        if "triage_status" not in fcols:
            sync_conn.execute(text("ALTER TABLE findings ADD COLUMN triage_status VARCHAR(32) DEFAULT 'open' NOT NULL"))
        if "triage_comment" not in fcols:
            sync_conn.execute(text("ALTER TABLE findings ADD COLUMN triage_comment TEXT"))
        if "triage_updated_at" not in fcols:
            sync_conn.execute(text("ALTER TABLE findings ADD COLUMN triage_updated_at DATETIME"))
        if "related_finding_ids" not in fcols:
            sync_conn.execute(text("ALTER TABLE findings ADD COLUMN related_finding_ids JSON DEFAULT '[]'"))

    # SQLAlchemy Enum(ScanStatus) persists *names* (PENDING/STOPPED/…).
    # A lowercase value like "stopped" makes list_scans 500 and the UI shows "нет связи".
    sync_conn.execute(
        text(
            "UPDATE scans SET status = upper(status) "
            "WHERE status IN ('pending','running','paused','completed','stopped','error')"
        )
    )


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_migrate_sqlite_columns)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with async_session() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
