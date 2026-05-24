"""WEBAUDIT-Red FastAPI service."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, HTTPException
from pydantic import BaseModel, Field

from webaudit_red import engagements
from webaudit_red.agent.loop import RedAgentLoop, new_engagement
from webaudit_red.auth_check import AuthorizationError, load_authorization_text
from webaudit_red.config import get_settings
from webaudit_red.mcp.manager import MCPManager


class StartEngagement(BaseModel):
    target: str = Field(..., min_length=8)
    objective: str = Field(default="Full authorized web penetration test")
    authorization_text: str | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.audit_dir.mkdir(parents=True, exist_ok=True)
    settings.engagements_dir.mkdir(parents=True, exist_ok=True)
    yield


app = FastAPI(
    title="WEBAUDIT-Red",
    description="Authorized AI red team agent with Kali sandbox. **Separate product from WEBAUDIT.**",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "product": "webaudit-red"}


@app.get("/disclaimer")
async def disclaimer() -> dict:
    path = Path(__file__).resolve().parent.parent / "DISCLAIMER.md"
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    return {"disclaimer": text}


@app.get("/mcp/servers")
async def mcp_servers() -> dict:
    return {"servers": MCPManager().list_servers(), "enabled": get_settings().mcp_enabled}


@app.get("/engagements")
async def list_engagements() -> list[dict]:
    return engagements.list_all()


@app.get("/engagements/{engagement_id}")
async def get_engagement(engagement_id: str) -> dict:
    st = engagements.get(engagement_id)
    if not st:
        raise HTTPException(404, "Engagement not found")
    return {
        "id": st.id,
        "target": st.target,
        "status": st.status,
        "turns": st.turns,
        "transcript": st.transcript,
        "error": st.error,
        "created_at": st.created_at,
    }


async def _run_engagement(state, objective: str) -> None:
    loop = RedAgentLoop(state)
    await loop.run(objective)
    engagements.save(state)


@app.post("/engagements", status_code=201)
async def start_engagement(body: StartEngagement, background_tasks: BackgroundTasks) -> dict:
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
        "message": "Red engagement running — poll GET /engagements/{id}",
    }
