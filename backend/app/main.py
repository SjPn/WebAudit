"""WEBAUDIT FastAPI application entry point."""

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routers import ai, auth, findings, red_team, scans, targets
from app.red_bootstrap import _RED_PKG
from app.config import get_settings
from app.logging_config import get_logger, setup_logging
from app.storage.database import init_db

settings = get_settings()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_logging(settings.debug)
    for d in (settings.screenshots_dir, settings.reports_dir, settings.har_dir, settings.wordlists_dir):
        Path(d).mkdir(parents=True, exist_ok=True)
    await init_db()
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
    yield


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
    "allow_credentials": True,
    "allow_methods": ["*"],
    "allow_headers": ["*"],
}
if settings.cors_allow_localhost_regex:
    # Any port on localhost / 127.0.0.1 (e.g. 5173 when 3000 is reserved by Hyper-V)
    _cors_kwargs["allow_origins"] = settings.cors_origins
    _cors_kwargs["allow_origin_regex"] = r"https?://(localhost|127\.0\.0\.1)(:\d+)?"
else:
    _cors_kwargs["allow_origins"] = settings.cors_origins

app.add_middleware(CORSMiddleware, **_cors_kwargs)

prefix = settings.api_prefix
app.include_router(auth.router, prefix=prefix)
app.include_router(targets.router, prefix=prefix)
app.include_router(scans.router, prefix=prefix)
app.include_router(findings.router, prefix=prefix)
app.include_router(ai.router, prefix=prefix)
app.include_router(red_team.router, prefix=prefix)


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
