"""Pytest fixtures."""

from pathlib import Path

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.main import app
from app.storage.models import Base


@pytest.fixture(autouse=True)
def repo_wordlists_dir(monkeypatch):
    """Tests use repo-root ``data/wordlists`` (Vault import target)."""
    root = Path(__file__).resolve().parents[2] / "data" / "wordlists"
    monkeypatch.setenv("WORDLISTS_DIR", str(root))
    from app.config import get_settings
    from app.payloads import wordlist_loader

    get_settings.cache_clear()
    wordlist_loader.wordlist_manifest.cache_clear()
    yield
    get_settings.cache_clear()
    wordlist_loader.wordlist_manifest.cache_clear()


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest_asyncio.fixture
async def db_session():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest_asyncio.fixture
async def client(db_session):
    from app.storage.database import get_db

    async def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac
    app.dependency_overrides.clear()
