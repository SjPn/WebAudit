"""AI analysis API."""

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.job_state import get_job, set_job
from app.ai.ollama_health import check_ollama
from app.ai.orchestrator import AgentOrchestrator
from app.api.schemas import AINoteResponse
from app.config import get_settings
from app.logging_config import get_logger
from app.storage.database import async_session, get_db
from app.storage.models import AINote, Endpoint, Finding, Scan, Target

router = APIRouter(prefix="/ai", tags=["ai"])
settings = get_settings()
logger = get_logger(__name__)

_running: set[str] = set()


@router.get("/health")
async def ai_health(probe: bool = False) -> dict:
    """Check AI provider readiness (Ollama model list + optional chat probe)."""
    if not settings.ai_enabled():
        return {
            "ok": False,
            "provider": settings.ai_provider,
            "message": "AI disabled. Set AI_PROVIDER=ollama or openai in .env",
        }
    if settings.ai_provider == "ollama":
        return await check_ollama(probe_chat=probe)
    return {"ok": True, "provider": settings.ai_provider, "message": "OpenAI configured"}


@router.get("/scans/{scan_id}/notes", response_model=list[AINoteResponse])
async def get_ai_notes(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[AINote]:
    result = await db.execute(
        select(AINote).where(AINote.scan_id == scan_id).order_by(AINote.created_at)
    )
    return list(result.scalars().all())


@router.get("/scans/{scan_id}/analyze/status")
async def get_ai_analysis_status(scan_id: str) -> dict:
    job = get_job(scan_id)
    return {
        **job,
        "ai_enabled": settings.ai_enabled(),
        "model": settings.ollama_model if settings.ai_provider == "ollama" else settings.openai_model,
        "provider": settings.ai_provider,
    }


@router.post("/scans/{scan_id}/analyze")
async def run_ai_analysis(
    scan_id: str,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> dict:
    if not settings.ai_enabled():
        raise HTTPException(
            400,
            "AI provider not configured. Set AI_PROVIDER=ollama in .env and restart backend.",
        )

    if settings.ai_provider == "ollama":
        health = await check_ollama(probe_chat=False)
        if not health.get("ok"):
            raise HTTPException(
                503,
                health.get("message", "Ollama is not ready"),
            )

    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")

    if scan_id in _running:
        return {
            "status": "running",
            "message": "AI analysis already in progress.",
            **get_job(scan_id),
        }

    await db.execute(delete(AINote).where(AINote.scan_id == scan_id))
    await db.commit()

    _running.add(scan_id)
    set_job(
        scan_id,
        status="running",
        step="starting",
        detail="Starting AI agents…",
        progress=0,
        findings_done=0,
        findings_total=0,
        error=None,
    )
    background_tasks.add_task(_run_ai_analysis_task, scan_id)

    model = settings.ollama_model if settings.ai_provider == "ollama" else settings.openai_model
    return {
        "status": "started",
        "ai_enabled": True,
        "ai_provider": settings.ai_provider,
        "message": (
            f"AI analysis started ({settings.ai_provider}: {model}). "
            "Progress updates every few seconds in the AI tab."
        ),
    }


async def _run_ai_analysis_task(scan_id: str) -> None:
    try:
        async with async_session() as db:
            scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
            if not scan:
                set_job(scan_id, status="error", error="Scan not found")
                return

            target = (
                await db.execute(select(Target).where(Target.id == scan.target_id))
            ).scalar_one()
            endpoints = (
                await db.execute(select(Endpoint).where(Endpoint.scan_id == scan_id))
            ).scalars().all()
            findings = (
                await db.execute(select(Finding).where(Finding.scan_id == scan_id))
            ).scalars().all()

            def _shrink_evidence(ev: dict) -> dict:
                out: dict = {}
                for k, v in list((ev or {}).items())[:12]:
                    s = str(v)
                    out[k] = s[:400] + ("…" if len(s) > 400 else "")
                return out

            findings_payload = [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "category": f.category,
                    "evidence": _shrink_evidence(f.evidence),
                }
                for f in findings
            ]
            max_f = settings.ollama_max_findings if settings.ai_provider == "ollama" else 8
            set_job(scan_id, findings_total=min(len(findings_payload), max_f))

            async def on_progress(step: str, pct: float, detail: str) -> None:
                set_job(
                    scan_id,
                    step=step,
                    progress=round(pct, 1),
                    detail=detail,
                    findings_done=get_job(scan_id).get("findings_done", 0),
                )
                if step == "vulnerability" and "LLM review" in detail:
                    try:
                        part = detail.split("LLM review ", 1)[1].split(":", 1)[0]
                        done_s, total_s = part.split("/")
                        set_job(
                            scan_id,
                            findings_done=int(done_s),
                            findings_total=int(total_s),
                        )
                    except (ValueError, IndexError):
                        pass

            orchestrator = AgentOrchestrator(db, scan_id, target_url=target.base_url)
            instruction = (scan.config or {}).get("scan_instruction")
            results = await orchestrator.run_full_analysis(
                target_url=target.base_url,
                safe_mode=target.safe_mode,
                endpoints=[
                    {"url": e.url, "method": e.method, "tags": e.tags} for e in endpoints
                ],
                findings=findings_payload,
                on_progress=on_progress,
                scan_instruction=instruction,
                max_findings=max_f,
            )

            for finding in findings:
                key = f"analysis_{finding.id}"
                if key in results:
                    finding.ai_analysis = results[key]

            await db.commit()
            set_job(
                scan_id,
                status="completed",
                step="done",
                progress=100,
                detail=f"Finished — {len(results)} agent outputs saved.",
            )
            logger.info("ai_background_complete", scan_id=scan_id, agents=len(results))
    except Exception as e:
        logger.exception("ai_background_failed", scan_id=scan_id)
        msg = str(e)
        if "Ollama" in msg or "ollama" in msg.lower():
            detail = msg
        else:
            detail = f"AI analysis failed: {msg}"
        set_job(scan_id, status="error", error=detail, detail=detail)
    finally:
        _running.discard(scan_id)


# Keep sync path for tests — not used by UI
@router.post("/scans/{scan_id}/analyze/sync")
async def run_ai_analysis_sync(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    if scan_id in _running:
        raise HTTPException(409, "Analysis already running")
    await _run_ai_analysis_task(scan_id)
    job = get_job(scan_id)
    return {"status": job.get("status"), "message": job.get("detail"), "ai_enabled": settings.ai_enabled()}
