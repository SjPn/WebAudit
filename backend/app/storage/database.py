"""Async database engine and session management."""

from collections.abc import AsyncGenerator
from pathlib import Path

from sqlalchemy import event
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


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with async_session() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
