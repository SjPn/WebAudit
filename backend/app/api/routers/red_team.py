"""Red team module — embedded WEBAUDIT-Red (single API instance)."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, HTTPException
from pydantic import BaseModel, Field

from app.red_bootstrap import _RED_PKG  # noqa: F401 — ensures path

try:
    from webaudit_red import engagements
    from webaudit_red.agent.autonomous import AutonomousEngagementLoop
    from webaudit_red.agent.loop import RedAgentLoop, new_engagement
    from webaudit_red.webaudit_client import ScanPreset
    from webaudit_red.auth_check import AuthorizationError, load_authorization_text
    from webaudit_red.config import get_settings as get_red_settings
    from webaudit_red.mcp.manager import MCPManager

    RED_AVAILABLE = True
except ImportError as e:
    RED_AVAILABLE = False
    _RED_IMPORT_ERROR = str(e)

router = APIRouter(prefix="/red", tags=["red-team"])


class StartEngagement(BaseModel):
    target: str = Field(..., min_length=8)
    objective: str = Field(default="Full authorized web penetration test")
    authorization_text: str | None = None


class StartAutonomousEngagement(BaseModel):
    target: str = Field(..., min_length=8)
    objective: str = Field(
        default="Autonomous authorized web pentest: WEBAUDIT scan, follow-ups, final report"
    )
    authorization_text: str | None = None
    scan_preset: str = Field(default="red", description="quick | full | red")


def _ensure_red() -> None:
    if not RED_AVAILABLE:
        raise HTTPException(
            503,
            f"Red team module unavailable: {_RED_IMPORT_ERROR}. "
            "Ensure red/webaudit_red is present.",
        )


@router.get("/health")
async def red_health() -> dict:
    _ensure_red()
    settings = get_red_settings()
    return {
        "status": "ok",
        "product": "webaudit-red",
        "embedded": True,
        "sandbox": settings.sandbox_container,
        "mcp_enabled": settings.mcp_enabled,
    }


@router.get("/modules")
async def red_modules() -> dict:
    """Capabilities mapped from Xalgorix + CyberStrike + CAI (UI hub)."""
    return {
        "groups": [
            {
                "id": "xalgorix",
                "title": "Methodology & DAST",
                "items": [
                    {"id": "methodology", "title": "24-phase WSTG pipeline", "route": "/?preset=red"},
                    {"id": "recon", "title": "Recon & dir discovery", "route": "/?preset=red"},
                    {"id": "waf", "title": "WAF-aware scanning", "route": "/?preset=waf_safe"},
                ],
            },
            {
                "id": "cyberstrike",
                "title": "CyberStrike patterns",
                "items": [
                    {"id": "oob", "title": "OOB blind SSRF/XSS", "route": "/?preset=red"},
                    {"id": "har", "title": "HAR import", "route": "/scans", "hint": "Upload on scan page"},
                    {"id": "nuclei", "title": "Nuclei templates", "route": "/?preset=red"},
                    {"id": "idor_roles", "title": "Cross-role IDOR", "route": "/?preset=red"},
                    {"id": "sarif", "title": "SARIF export", "route": "/scans", "hint": "Export on scan page"},
                ],
            },
            {
                "id": "cai",
                "title": "CAI-style agent",
                "items": [
                    {"id": "autonomous", "title": "Autonomous engagement (Phase A)", "route": "/red#autonomous"},
                    {"id": "agent", "title": "AI red agent + sandbox", "route": "/red#agent"},
                    {"id": "mcp", "title": "MCP tools", "route": "/red#agent"},
                ],
            },
        ]
    }


@router.get("/disclaimer")
async def disclaimer() -> dict:
    from app.red_bootstrap import _RED_PKG

    path = _RED_PKG / "DISCLAIMER.md"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    return {"disclaimer": text}


@router.get("/mcp/servers")
async def mcp_servers() -> dict:
    _ensure_red()
    return {"servers": MCPManager().list_servers(), "enabled": get_red_settings().mcp_enabled}


@router.get("/engagements")
async def list_engagements() -> list[dict]:
    _ensure_red()
    return engagements.list_all()


@router.get("/engagements/{engagement_id}")
async def get_engagement(engagement_id: str) -> dict:
    _ensure_red()
    st = engagements.get(engagement_id)
    if not st:
        raise HTTPException(404, "Engagement not found")
    return {
        "id": st.id,
        "target": st.target,
        "status": st.status,
        "mode": getattr(st, "mode", "interactive"),
        "scan_id": getattr(st, "scan_id", None),
        "final_report": getattr(st, "final_report", None),
        "turns": st.turns,
        "transcript": st.transcript,
        "error": st.error,
        "created_at": st.created_at,
    }


async def _run_engagement(state, objective: str) -> None:
    loop = RedAgentLoop(state)
    await loop.run(objective)
    engagements.save(state)


async def _run_autonomous(state, objective: str, preset: str) -> None:
    p: ScanPreset = preset if preset in ("quick", "full", "red") else "red"
    try:
        loop = AutonomousEngagementLoop(state)
        await loop.run(objective, preset=p)
    except Exception as e:
        state.status = "error"
        state.error = str(e)
        state.transcript.append(f"[error] Autonomous engagement failed: {e}")
    engagements.save(state)


@router.post("/engagements/autonomous", status_code=201)
async def start_autonomous_engagement(
    body: StartAutonomousEngagement, background_tasks: BackgroundTasks
) -> dict:
    """Phase A: start WEBAUDIT scan, poll findings/events, rule follow-ups, FINAL REPORT."""
    _ensure_red()
    try:
        auth = load_authorization_text(body.authorization_text)
    except AuthorizationError as e:
        raise HTTPException(403, str(e)) from e
    state = new_engagement(body.target, auth)
    state.mode = "autonomous"
    engagements.save(state)
    preset = body.scan_preset if body.scan_preset in ("quick", "full", "red") else "red"
    background_tasks.add_task(_run_autonomous, state, body.objective, preset)
    return {
        "id": state.id,
        "status": "started",
        "mode": "autonomous",
        "target": state.target,
        "scan_preset": preset,
        "message": "Autonomous engagement running — poll GET /api/v1/red/engagements/{id}",
    }


@router.post("/engagements", status_code=201)
async def start_engagement(body: StartEngagement, background_tasks: BackgroundTasks) -> dict:
    _ensure_red()
    try:
        auth = load_authorization_text(body.authorization_text)
    except AuthorizationError as e:
        raise HTTPException(403, str(e)) from e
    state = new_engagement(body.target, auth)
    engagements.save(state)
    background_tasks.add_task(_run_engagement, state, body.objective)
    return {
        "id": state.id,
        "status": "started",
        "target": state.target,
        "message": "Red engagement running — poll GET /api/v1/red/engagements/{id}",
    }
