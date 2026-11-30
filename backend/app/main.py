"""WEBAUDIT FastAPI application entry point."""

from contextlib import asynccontextmanager
from pathlib import Path

import asyncio

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routers import ai, auth, benchmarks, findings, infra, product, red_team, scans, smb, targets
from app.red_bootstrap import _RED_PKG
from app.config import get_settings
from app.logging_config import get_logger, setup_logging
from app.storage.database import init_db, async_session
from app.scans.watchdog import reconcile_stale_scans

settings = get_settings()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging(settings.debug)
    for d in (settings.screenshots_dir, settings.reports_dir, settings.har_dir, settings.wordlists_dir):
        Path(d).mkdir(parents=True, exist_ok=True)
    # Retry DB init — Coolify/Postgres volume may not accept connections on first tick.
    last_exc: Exception | None = None
    for attempt in range(1, 16):
        try:
            await init_db()
            last_exc = None
            break
        except Exception as exc:
            last_exc = exc
            logger.warning("init_db_retry", attempt=attempt, error=str(exc))
            await asyncio.sleep(2)
    if last_exc is not None:
        logger.error("init_db_failed", error=str(last_exc))
        raise last_exc
    async with async_session() as db:
        n = await reconcile_stale_scans(db)
        if n:
            logger.info("scan_watchdog_startup", reconciled=n)

    async def _watchdog_loop() -> None:
        while True:
            await asyncio.sleep(1800)
            try:
                async with async_session() as db:
                    count = await reconcile_stale_scans(db)
                    if count:
                        logger.info("scan_watchdog", reconciled=count)
            except Exception as exc:
                logger.warning("scan_watchdog_error", error=str(exc))
            try:
                from app.scans.smb_monitor import run_due_smb_monitors

                await run_due_smb_monitors()
            except Exception as exc:
                logger.warning("smb_monitor_error", error=str(exc))

    watchdog_task = asyncio.create_task(_watchdog_loop())
    if _RED_PKG.is_dir():
        try:
            from webaudit_red.config import get_settings as get_red_settings

            rs = get_red_settings()
            rs.audit_dir.mkdir(parents=True, exist_ok=True)
            rs.engagements_dir.mkdir(parents=True, exist_ok=True)
            logger.info("red_team_module_ready", embedded=True)
        except ImportError:
            logger.warning("red_team_module_import_failed")
    if settings.ai_enabled():
        if settings.ai_provider == "ollama":
            logger.info(
                "ai_provider_ready",
                provider="ollama",
                model=settings.ollama_model,
                base_url=settings.ollama_base_url,
            )
        else:
            logger.info("ai_provider_ready", provider=settings.ai_provider)
    else:
        logger.warning(
            "ai_provider_disabled",
            hint="Set AI_PROVIDER=ollama or openai in .env and restart",
        )
    try:
        yield
    finally:
        watchdog_task.cancel()


app = FastAPI(
    title=settings.app_name,
    description=(
        "AI-assisted web application security testing platform. "
        "**AUTHORIZED TESTING ONLY** — all targets require explicit authorization."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

_cors_kwargs: dict = {
    "allow_methods": ["*"],
    "allow_headers": ["*"],
}
_origins = [o for o in (settings.cors_origins or []) if o]
# Starlette forbids allow_origins=["*"] together with allow_credentials=True.
if not _origins or _origins == ["*"]:
    _cors_kwargs["allow_origins"] = ["*"]
    _cors_kwargs["allow_credentials"] = False
else:
    _cors_kwargs["allow_origins"] = _origins
    _cors_kwargs["allow_credentials"] = True
if settings.cors_allow_localhost_regex:
    # Any port on localhost / 127.0.0.1 (e.g. 5173 when 3000 is reserved by Hyper-V)
    _cors_kwargs["allow_origin_regex"] = r"https?://(localhost|127\.0\.0\.1)(:\d+)?"

app.add_middleware(CORSMiddleware, **_cors_kwargs)

prefix = settings.api_prefix
app.include_router(auth.router, prefix=prefix)
app.include_router(targets.router, prefix=prefix)
app.include_router(scans.router, prefix=prefix)
app.include_router(infra.router, prefix=prefix)
app.include_router(findings.router, prefix=prefix)
app.include_router(benchmarks.router, prefix=prefix)
app.include_router(ai.router, prefix=prefix)
app.include_router(red_team.router, prefix=prefix)
app.include_router(smb.router, prefix=prefix)
app.include_router(product.router, prefix=prefix)


@app.get("/api/v1/health")
async def health() -> dict[str, str]:
    return {"status": "healthy", "service": settings.app_name}


@app.get("/")
async def root() -> dict[str, str]:
    return {
        "service": settings.app_name,
        "docs": "/docs",
        "authorization_required": "true",
    }
