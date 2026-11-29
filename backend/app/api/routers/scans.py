"""Scan management API."""

import asyncio
import shutil
from typing import Any

from pathlib import Path

from datetime import datetime, timezone

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import joinedload

from app.agents.scan_orchestrator import ScanOrchestrator
from app.api.methodology import METHODOLOGY_PHASES
from app.api.scan_activity import register_scan_event_hook
from app.api.scan_options import (
    THREAT_TOOLTIPS,
    DEFAULT_THREAT_TYPES,
    FUZZ_PAYLOAD_KEYS,
    LOGIC_THREAT_KEYS,
    SCAN_MODULES,
    THREAT_TYPES,
)
from app.api.schemas import (
    CredentialTestRequest,
    EndpointResponse,
    EventExplainResponse,
    FindingResponse,
    QuickScanRequest,
    ScanApproval,
    ScanCompareResponse,
    ScanCreate,
    ScanModuleGuideResponse,
    ScanModulesConfig,
    ReportFileInfo,
    ReportMarkdownResponse,
    ScanEventResponse,
    ScanManageUpdate,
    ScanResponse,
    TransactionResponse,
    AttackChainResponse,
    FindingGroupSummary,
)
from app.ai.explain import explain_scan_event
from app.api.target_service import get_or_create_target
from app.auth.audit import AuditService
from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.config import get_settings
from app.knowledge.attack_chain import suggest_attack_chains
from app.knowledge.report_templates import (
    client_delivery_pack,
    executive_summary,
    technical_appendix,
)
from app.knowledge.scan_regression import compare_scans
from app.knowledge.finding_duplicates import group_findings
from app.api.scan_response import scan_to_response
from app.scans.watchdog import reconcile_stale_scans
from app.reports.generator import ReportGenerator
from app.scanners.credentials import CredentialAuditor
from app.scanners.http_client import ScopedHttpClient
from app.api.scan_events import register_scan_broadcast
from app.storage.database import async_session, get_db
from app.storage.models import Endpoint, Finding, HttpTransaction, Scan, ScanEvent, ScanStatus, Target

router = APIRouter(prefix="/scans", tags=["scans"])
settings = get_settings()

_active_scans: dict[str, ScanOrchestrator] = {}
_ws_clients: dict[str, list[WebSocket]] = {}
_scan_options_cache: dict[str, tuple[float, dict]] = {}
_SCAN_OPTIONS_CACHE_TTL_SEC = 45.0
_scan_queue_sem: asyncio.Semaphore | None = None


def _get_scan_queue_sem() -> asyncio.Semaphore:
    """Limit parallel scan workers so API stays responsive under fuzz load."""
    global _scan_queue_sem
    if _scan_queue_sem is None:
        n = max(1, int(getattr(settings, "max_concurrent_scans", 2) or 2))
        _scan_queue_sem = asyncio.Semaphore(n)
    return _scan_queue_sem


def _build_scan_config(
    modules: ScanModulesConfig,
    threat_types: list[str],
    extra: dict | None = None,
) -> dict:
    valid_threats = [t for t in threat_types if t in THREAT_TYPES]
    if not valid_threats:
        valid_threats = DEFAULT_THREAT_TYPES
    fuzz_threats = [t for t in valid_threats if t in FUZZ_PAYLOAD_KEYS]
    logic_threats = [t for t in valid_threats if t in LOGIC_THREAT_KEYS]
    if modules.fuzz and not fuzz_threats:
        fuzz_threats = [t for t in DEFAULT_THREAT_TYPES if t in FUZZ_PAYLOAD_KEYS]
    cfg = {
        "enable_recon": modules.recon,
        "enable_dir_discovery": modules.dir_discovery,
        "enable_waf_detect": modules.waf_detect,
        "enable_crawl": modules.crawl,
        "enable_secrets": modules.secrets,
        "enable_cache_audit": modules.cache_audit,
        "enable_security": modules.security,
        "enable_policy": modules.policy,
        "enable_api_checks": modules.api_checks,
        "enable_extended": modules.extended,
        "enable_active": modules.active,
        "enable_credential_brute": modules.credential_brute,
        "enable_infra": modules.infra,
        "credential_wordlist_mode": (
            modules.credential_wordlist
            if modules.credential_brute and modules.credential_wordlist in ("full", "top500")
            else get_settings().credential_wordlist_mode_default
        ),
        "credential_full_wordlist": modules.credential_brute
        and modules.credential_wordlist == "full"
        and not modules.safe_mode,
        "enable_fuzz": modules.fuzz,
        "enable_browser": modules.browser,
        "safe_mode": modules.safe_mode,
        "confirmed_only": modules.confirmed_only,
        "enable_fuzz_verify": True,
        "fuzz_verify": True,
        "threat_types": fuzz_threats,
        "logic_threats": logic_threats,
        "enable_oob": settings.enable_oob_default,
        "enable_nuclei": modules.infra or settings.enable_nuclei_default,
        "auth_enabled": modules.auth_enabled,
        "auth": {
            "enabled": modules.auth_enabled,
            "login_url": modules.auth_login_url,
            "username": modules.auth_username,
            "password": modules.auth_password,
            "bearer_token": modules.auth_bearer,
        },
        **(extra or {}),
    }
    return cfg


def _apply_methodology_scan_flags(
    config: dict,
    methodology_phases: list[str] | None,
    modules: ScanModulesConfig,
) -> None:
    """Turn on nuclei/OOB when selected in methodology or red-style modules."""
    selected = methodology_phases
    all_phases = selected is None or len(selected) == 0
    if all_phases or (selected and "nuclei" in selected):
        config["enable_nuclei"] = True
    if all_phases or (selected and "oob" in selected):
        config["enable_oob"] = True
    if modules.infra:
        config["enable_infra"] = True
        config["enable_nuclei"] = True


async def _start_scan(
    db: AsyncSession,
    target: Target,
    config: dict,
    background_tasks: BackgroundTasks,
) -> Scan:
    retest_id = config.get("retest_from_scan_id")
    if retest_id and not config.get("retest_urls"):
        prev = await db.execute(select(Finding).where(Finding.scan_id == retest_id))
        urls: list[str] = []
        for f in prev.scalars().all():
            ev = f.evidence or {}
            u = ev.get("request_url") or ev.get("url")
            if u and u not in urls:
                urls.append(str(u))
        config["retest_urls"] = urls[:200]
    if retest_id or config.get("retest_urls"):
        config["retest_mode"] = True
    scan = Scan(target_id=target.id, config=config)
    db.add(scan)
    await AuditService(db).log("scan_started", scan_id=scan.id, target_id=target.id)
    await db.flush()
    scan_id = scan.id
    await db.commit()
    await db.refresh(scan)
    background_tasks.add_task(_run_scan, scan_id)
    return scan


async def _progress_pump(scan_id: str, stop: asyncio.Event) -> None:
    while not stop.is_set():
        await _broadcast_progress(scan_id)
        try:
            await asyncio.wait_for(stop.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            continue


async def _run_scan(scan_id: str) -> None:
    """Run scan in a dedicated session (retries until the scan row is visible)."""
    sem = _get_scan_queue_sem()
    await sem.acquire()
    try:
        for attempt in range(10):
            await asyncio.sleep(0.15 * (attempt + 1))
            async with async_session() as db:
                result = await db.execute(select(Scan).where(Scan.id == scan_id))
                if result.scalar_one_or_none() is None:
                    continue
                orchestrator = ScanOrchestrator(db, scan_id)
                _active_scans[scan_id] = orchestrator
                pump_stop = asyncio.Event()
                pump_task = asyncio.create_task(_progress_pump(scan_id, pump_stop))
                try:
                    await orchestrator.run()
                    await db.commit()
                except Exception as exc:
                    await db.rollback()
                    async with async_session() as err_db:
                        res = await err_db.execute(select(Scan).where(Scan.id == scan_id))
                        scan = res.scalar_one_or_none()
                        if scan:
                            scan.status = ScanStatus.ERROR
                            scan.error_message = str(exc)[:500]
                            await err_db.commit()
                    raise
                finally:
                    pump_stop.set()
                    pump_task.cancel()
                    try:
                        await pump_task
                    except asyncio.CancelledError:
                        pass
                    _active_scans.pop(scan_id, None)
                    await _broadcast_progress(scan_id)
                return
        # Scan row never appeared
        import structlog

        structlog.get_logger(__name__).error("scan_not_found_for_background", scan_id=scan_id)
    finally:
        sem.release()


async def _broadcast_progress(scan_id: str) -> None:
    clients = _ws_clients.get(scan_id, [])
    if not clients:
        return
    async with async_session() as db:
        result = await db.execute(select(Scan).where(Scan.id == scan_id))
        scan = result.scalar_one_or_none()
        if not scan:
            return
        ep_count = (
            await db.scalar(
                select(func.count()).select_from(Endpoint).where(Endpoint.scan_id == scan_id)
            )
            or 0
        )
        tx_count = (
            await db.scalar(
                select(func.count())
                .select_from(HttpTransaction)
                .where(HttpTransaction.scan_id == scan_id)
            )
            or 0
        )
        finding_count = (
            await db.scalar(
                select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)
            )
            or 0
        )
        ev_result = await db.execute(
            select(ScanEvent)
            .where(ScanEvent.scan_id == scan_id)
            .order_by(ScanEvent.created_at.desc())
            .limit(15)
        )
        recent_events = [
            {
                "event_type": e.event_type,
                "level": e.level,
                "message": e.message,
                "detail": e.detail,
                "created_at": e.created_at.isoformat() if e.created_at else None,
            }
            for e in reversed(list(ev_result.scalars().all()))
        ]
        data = {
            "scan_id": scan_id,
            "status": scan.status.value,
            "progress": scan.progress_percent,
            "phase": scan.current_phase,
            "phases": scan.phases,
            "endpoints_count": ep_count,
            "transactions_count": tx_count,
            "findings_count": finding_count,
            "recent_events": recent_events,
        }
    dead = []
    for ws in clients:
        try:
            await ws.send_json(data)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.remove(ws)


async def _push_scan_event(scan_id: str, payload: dict) -> None:
    clients = _ws_clients.get(scan_id, [])
    if not clients:
        return
    dead = []
    for ws in clients:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.remove(ws)


def _minimal_scan_options(*, error: str | None = None) -> dict:
    """Fallback when options builder fails — UI can still start scans."""
    return {
        "modules": SCAN_MODULES,
        "threat_types": THREAT_TYPES,
        "threat_tooltips": THREAT_TOOLTIPS,
        "methodology_phases": METHODOLOGY_PHASES,
        "wordlists": {},
        "credential_wordlists": {},
        "methodology_checklist": {"sections": [], "source": None},
        "playbooks": {"count": 0, "samples": {}},
        "infra": {
            "sandbox_enabled": settings.infra_sandbox_enabled,
            "sandbox_available": False,
            "container": settings.infra_sandbox_container,
            "domains": [],
            "tools": {},
            "hint": "docker compose -f docker-compose.red.yml up -d red-sandbox",
        },
        "nuclei": {"available": False, "runner": None},
        "playwright": {"available": False},
        "module_requirements": {},
        "ai": {"provider": settings.ai_provider, "configured": False, "reachable": False},
        "options_error": error,
    }


async def _build_scan_options_payload(*, lite: bool) -> dict:
    from app.api.module_requirements import (
        AI_FEATURES_RU,
        MODULE_REQUIREMENTS_META,
        ollama_reachable,
        playwright_available,
    )
    from app.infra.bridge import sandbox_exec
    from app.knowledge.infra_playbooks import load_infra_playbooks
    from app.knowledge.methodology import load_web_checklist
    from app.knowledge.playbooks import load_playbooks, playbooks_for_tool
    from app.payloads.wordlist_loader import wordlist_manifest
    from app.scanners.credential_paths import credential_wordlist_stats

    infra_ok = False
    sandbox_tools: dict[str, bool] = {}
    if not lite and settings.infra_sandbox_enabled:
        sandbox_ping = await sandbox_exec("echo WEBAUDIT_INFRA_OK", timeout=8)
        infra_ok = (
            sandbox_ping.get("exit_code") == 0
            and "WEBAUDIT_INFRA_OK" in (sandbox_ping.get("stdout") or "")
        )
        if infra_ok:
            probes = (
                ("nmap", "nmap --version"),
                ("nuclei", "nuclei -version"),
                ("sqlmap", "sqlmap --version 2>&1 | head -1"),
                ("metasploit", "which msfconsole"),
                ("crackmapexec", "which crackmapexec"),
                ("ffuf", "ffuf -V 2>&1 | head -1"),
            )

            async def _probe(tool_probe: tuple[str, str]) -> tuple[str, bool]:
                tool, cmd = tool_probe
                res = await sandbox_exec(cmd, timeout=12)
                return tool, (res.get("exit_code") or 1) == 0

            sandbox_tools = dict(await asyncio.gather(*[_probe(p) for p in probes]))

    pw_ok = playwright_available()
    ai_configured = settings.ai_enabled()
    ai_reachable = False
    if settings.ai_provider == "ollama" and ai_configured:
        ai_reachable = await ollama_reachable(settings.ollama_base_url)
    elif settings.ai_provider == "openai" and ai_configured:
        ai_reachable = bool(settings.openai_api_key)

    module_requirements: dict[str, dict] = {}
    for mod_id, meta in MODULE_REQUIREMENTS_META.items():
        if mod_id == "infra":
            ok = settings.infra_sandbox_enabled and infra_ok
        elif mod_id == "browser":
            ok = pw_ok
        else:
            ok = True
        module_requirements[mod_id] = {
            **meta,
            "ok": ok,
            "enabled_on_server": settings.infra_sandbox_enabled if mod_id == "infra" else True,
        }

    nuclei_host = bool(shutil.which("nuclei"))
    nuclei_ok = nuclei_host or sandbox_tools.get("nuclei", False)

    try:
        cred_wl = credential_wordlist_stats()
    except Exception:
        cred_wl = {}

    try:
        playbooks_block = {
            "count": load_playbooks()["count"],
            "samples": {
                "curl": playbooks_for_tool("curl", limit=5),
                "ffuf": playbooks_for_tool("ffuf", limit=5),
                "sqlmap": playbooks_for_tool("sqlmap", limit=5),
            },
        }
    except Exception:
        playbooks_block = {"count": 0, "samples": {}}

    return {
        "modules": SCAN_MODULES,
        "threat_types": THREAT_TYPES,
        "threat_tooltips": THREAT_TOOLTIPS,
        "methodology_phases": METHODOLOGY_PHASES,
        "wordlists": wordlist_manifest(),
        "credential_wordlists": cred_wl,
        "methodology_checklist": load_web_checklist(),
        "playbooks": playbooks_block,
        "infra": {
            "sandbox_enabled": settings.infra_sandbox_enabled,
            "sandbox_available": infra_ok,
            "container": settings.infra_sandbox_container,
            "domains": load_infra_playbooks().get("domains") or [],
            "tools": sandbox_tools,
            "hint": (
                "docker compose -f docker-compose.red.yml up -d red-sandbox"
                if not infra_ok
                else None
            ),
            "lite": lite,
        },
        "nuclei": {
            "available": nuclei_ok,
            "runner": "host" if nuclei_host else ("sandbox" if sandbox_tools.get("nuclei") else None),
        },
        "playwright": {"available": pw_ok},
        "module_requirements": module_requirements,
        "ai": {
            "provider": settings.ai_provider,
            "configured": ai_configured,
            "reachable": ai_reachable,
            "model": settings.ollama_model if settings.ai_provider == "ollama" else settings.openai_model,
            "features_ru": AI_FEATURES_RU,
            "hint_ru": (
                "Запустите Ollama и проверьте GET /api/v1/ai/health"
                if settings.ai_provider == "ollama" and not ai_reachable
                else (
                    "Задайте OPENAI_API_KEY в .env"
                    if settings.ai_provider == "openai" and not ai_reachable
                    else None
                )
            ),
        },
    }


@router.get("/options")
async def get_scan_options(
    refresh: bool = Query(False, description="Bypass options cache"),
    lite: bool = Query(True, description="Skip Docker/infra probes (fast UI load)"),
) -> dict:
    """Available scan modules and threat types for UI checkboxes."""
    import time

    from app.logging_config import get_logger

    logger = get_logger(__name__)
    cache_key = "lite" if lite else "full"
    global _scan_options_cache
    now = time.monotonic()
    cached = _scan_options_cache.get(cache_key)
    if (
        not refresh
        and cached is not None
        and now - cached[0] < _SCAN_OPTIONS_CACHE_TTL_SEC
    ):
        return cached[1]

    try:
        payload = await _build_scan_options_payload(lite=lite)
    except Exception as e:
        logger.exception("scan_options_failed", lite=lite)
        payload = _minimal_scan_options(error=str(e))

    _scan_options_cache[cache_key] = (now, payload)
    return payload


@router.get("/threat-model")
async def get_threat_model_checklist() -> dict:
    """Design / crypto threat-model checklist (manual + AI; not DAST probes)."""
    from app.knowledge.threat_model import threat_model_bundle

    return threat_model_bundle()


@router.post("/readiness")
async def post_scan_readiness(body: dict[str, Any] | None = None) -> dict:
    """Predict coverage / blockers before starting a scan (client-assurance gate)."""
    from app.knowledge.scan_readiness import evaluate_readiness

    payload = body or {}
    oob_ok: bool | None = None
    if payload.get("check_oob"):
        try:
            from app.oob.client import register_oob_session

            sess = await register_oob_session()
            oob_ok = sess is not None
        except Exception:
            oob_ok = False
    return evaluate_readiness(
        payload.get("config"),
        modules=payload.get("modules"),
        threat_types=payload.get("threat_types"),
        auth_roles=payload.get("auth_roles"),
        assurance_mode=bool(payload.get("assurance_mode")),
        oob_reachable=oob_ok,
    )


def _scan_reports_dir() -> Path:
    return Path(settings.reports_dir)


def _list_report_files(scan_id: str) -> list[ReportFileInfo]:
    out: list[ReportFileInfo] = []
    base = _scan_reports_dir()
    if not base.is_dir():
        return out
    for path in sorted(base.glob(f"report_{scan_id}.*"), key=lambda p: p.stat().st_mtime, reverse=True):
        suffix = path.suffix.lower()
        fmt = "pdf" if suffix == ".pdf" else suffix.lstrip(".") or "unknown"
        st = path.stat()
        out.append(
            ReportFileInfo(
                format=fmt,
                filename=path.name,
                size_bytes=st.st_size,
                created_at=datetime.fromtimestamp(st.st_mtime, tz=timezone.utc),
            )
        )
    return out


@router.post("/reconcile-stale")
async def reconcile_stale(db: AsyncSession = Depends(get_db)) -> dict[str, int]:
    """Mark long-running scans as timed out (watchdog)."""
    count = await reconcile_stale_scans(db)
    return {"reconciled": count}


@router.get("", response_model=list[ScanResponse])
async def list_scans(
    show_hidden: bool = Query(False, description="Include hidden scans"),
    show_deleted: bool = Query(False, description="Include soft-deleted scans"),
    db: AsyncSession = Depends(get_db),
) -> list[ScanResponse]:
    await reconcile_stale_scans(db)
    q = select(Scan).options(joinedload(Scan.target)).order_by(Scan.started_at.desc().nulls_last())
    if not show_deleted:
        q = q.where(Scan.deleted_at.is_(None))
    if not show_hidden:
        q = q.where(Scan.hidden.is_(False))
    result = await db.execute(q)
    return [scan_to_response(s) for s in result.scalars().unique().all()]


@router.post("/quick", response_model=ScanResponse, status_code=201)
async def quick_scan(
    data: QuickScanRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> ScanResponse:
    """Enter URL + options → start scan immediately (no separate allowlist step)."""
    target = await get_or_create_target(db, data.url, safe_mode=data.modules.safe_mode)
    config = _build_scan_config(data.modules, data.threat_types)
    _apply_methodology_scan_flags(config, data.methodology_phases, data.modules)
    if data.scan_instruction:
        config["scan_instruction"] = data.scan_instruction.strip()
    if data.methodology_phases:
        config["methodology_phases"] = data.methodology_phases
    if data.auth_roles:
        config["auth_roles"] = [r.model_dump() for r in data.auth_roles]
        # Wire first role into primary crawl/active session (auth_helper).
        first = data.auth_roles[0]
        config["auth_enabled"] = True
        config["auth"] = {
            "enabled": True,
            "username": first.username,
            "password": first.password,
            "login_url": first.login_url,
            "cookies": first.cookies or {},
            "bearer": first.bearer,
        }
    if data.config:
        incoming = dict(data.config)
        # Preserve/merge auth so verify_url and CSRF hints from config.auth survive.
        if isinstance(incoming.get("auth"), dict):
            base_auth = dict(config.get("auth") or {})
            base_auth.update(incoming.pop("auth"))
            base_auth["enabled"] = True
            config["auth"] = base_auth
            config["auth_enabled"] = True
        config.update(incoming)
    scan = await _start_scan(db, target, config, background_tasks)
    return scan_to_response(scan, target)


@router.post("", response_model=ScanResponse, status_code=201)
async def create_scan(
    data: ScanCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> ScanResponse:
    result = await db.execute(select(Target).where(Target.id == data.target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")

    modules = data.modules or ScanModulesConfig()
    threats = data.threat_types or DEFAULT_THREAT_TYPES
    config = _build_scan_config(modules, threats, data.config)
    scan = await _start_scan(db, target, config, background_tasks)
    return scan_to_response(scan, target)


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> ScanResponse:
    result = await db.execute(
        select(Scan).options(joinedload(Scan.target)).where(Scan.id == scan_id)
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan_to_response(scan)


@router.patch("/{scan_id}", response_model=ScanResponse)
async def update_scan(
    scan_id: str,
    data: ScanManageUpdate,
    db: AsyncSession = Depends(get_db),
) -> ScanResponse:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan or scan.deleted_at is not None:
        raise HTTPException(404, "Scan not found")
    if data.hidden is not None:
        scan.hidden = data.hidden
    return scan_to_response(scan)


@router.delete("/{scan_id}", status_code=204)
async def delete_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> None:
    """Soft-delete scan (hidden from lists). Use permanent=true to purge DB + report files."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    scan.deleted_at = datetime.now(timezone.utc)
    scan.hidden = True
    orchestrator = _active_scans.get(scan_id)
    if orchestrator:
        orchestrator.stop()
    await AuditService(db).log("scan_deleted", scan_id=scan_id)


@router.post("/{scan_id}/restore", response_model=ScanResponse)
async def restore_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> ScanResponse:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    scan.deleted_at = None
    return scan_to_response(scan)


@router.delete("/{scan_id}/permanent", status_code=204)
async def purge_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> None:
    """Hard-delete scan row and on-disk PDF reports."""
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    orchestrator = _active_scans.get(scan_id)
    if orchestrator:
        orchestrator.stop()
    for path in _scan_reports_dir().glob(f"report_{scan_id}.*"):
        path.unlink(missing_ok=True)
    await db.delete(scan)
    await AuditService(db).log("scan_purged", scan_id=scan_id)


@router.get("/{scan_id}/reports", response_model=list[ReportFileInfo])
async def list_scan_reports(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[ReportFileInfo]:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    if not result.scalar_one_or_none():
        raise HTTPException(404, "Scan not found")
    return _list_report_files(scan_id)


@router.delete("/{scan_id}/reports/{format}", status_code=204)
async def delete_scan_report(
    scan_id: str,
    format: str,
    db: AsyncSession = Depends(get_db),
) -> None:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    if not result.scalar_one_or_none():
        raise HTTPException(404, "Scan not found")
    removed = False
    pattern = f"report_{scan_id}.pdf" if format == "pdf" else f"report_{scan_id}.{format}*"
    for path in _scan_reports_dir().glob(pattern):
        path.unlink(missing_ok=True)
        removed = True
    if not removed:
        raise HTTPException(404, "Report file not found")


@router.post("/{scan_id}/stop")
async def emergency_stop(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")

    scan.emergency_stopped = True
    scan.status = ScanStatus.STOPPED
    orchestrator = _active_scans.get(scan_id)
    if orchestrator:
        orchestrator.stop()

    await AuditService(db).log("emergency_stop", scan_id=scan_id)
    return {"status": "stopped", "scan_id": scan_id}


@router.post("/{scan_id}/approve")
async def manual_approval(
    scan_id: str,
    approval: ScanApproval,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not approval.approved:
        raise HTTPException(400, "Action not approved")
    await AuditService(db).log(
        "manual_approval",
        scan_id=scan_id,
        details={"action": approval.action},
    )
    return {"status": "approved", "action": approval.action}


@router.get("/{scan_id}/endpoints", response_model=list[EndpointResponse])
async def list_endpoints(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[Endpoint]:
    result = await db.execute(select(Endpoint).where(Endpoint.scan_id == scan_id))
    return list(result.scalars().all())


@router.get("/{scan_id}/findings", response_model=list[FindingResponse])
async def list_findings(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[Finding]:
    result = await db.execute(select(Finding).where(Finding.scan_id == scan_id))
    return list(result.scalars().all())


def _finding_row_dict(f: Finding) -> dict:
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "title": f.title,
        "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
        "category": f.category,
        "description": f.description,
        "evidence": f.evidence or {},
        "reproduction_steps": f.reproduction_steps or [],
        "false_positive": f.false_positive,
        "triage_status": getattr(f, "triage_status", None) or "open",
        "triage_comment": getattr(f, "triage_comment", None),
        "related_finding_ids": getattr(f, "related_finding_ids", None) or [],
        "created_at": f.created_at,
    }


@router.get("/{scan_id}/finding-groups", response_model=list[FindingGroupSummary])
async def scan_finding_groups(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[dict]:
    if not (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none():
        raise HTTPException(404, "Scan not found")
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    return group_findings([_finding_row_dict(f) for f in rows])


@router.get("/{scan_id}/compare", response_model=ScanCompareResponse)
async def compare_scan_findings(
    scan_id: str,
    baseline: str = Query(..., description="Baseline scan id for regression diff"),
    db: AsyncSession = Depends(get_db),
) -> dict:
    for sid in (scan_id, baseline):
        if not (await db.execute(select(Scan).where(Scan.id == sid))).scalar_one_or_none():
            raise HTTPException(404, f"Scan not found: {sid}")
    cur_rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    base_rows = (await db.execute(select(Finding).where(Finding.scan_id == baseline))).scalars().all()
    diff = compare_scans([_finding_row_dict(f) for f in base_rows], [_finding_row_dict(f) for f in cur_rows])
    return {
        "baseline_scan_id": baseline,
        "current_scan_id": scan_id,
        **diff,
    }


@router.get("/{scan_id}/attack-chains", response_model=list[AttackChainResponse])
async def scan_attack_chains(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[dict]:
    if not (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none():
        raise HTTPException(404, "Scan not found")
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    return suggest_attack_chains([_finding_row_dict(f) for f in rows])


@router.get("/{scan_id}/report-markdown", response_model=ReportMarkdownResponse)
async def scan_report_markdown(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    target = (await db.execute(select(Target).where(Target.id == scan.target_id))).scalar_one_or_none()
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    findings = [_finding_row_dict(f) for f in rows]
    target_url = target.base_url if target else ""
    client_name = getattr(target, "client_name", None) if target else None
    from app.knowledge.coverage_score import build_coverage_report

    coverage = (scan.config or {}).get("coverage")
    if not isinstance(coverage, dict) or "score" not in coverage:
        coverage = build_coverage_report(
            scan.config or {},
            phases=scan.phases or {},
            findings_hint=[{"evidence": f.get("evidence") or {}, "category": f.get("category")} for f in findings],
        )
    exec_md = executive_summary(
        findings, target_url=target_url, client_name=client_name, coverage=coverage
    )
    tech_md = technical_appendix(findings)
    client_md = client_delivery_pack(
        findings, target_url=target_url, client_name=client_name, coverage=coverage
    )
    return {
        "executive": exec_md,
        "technical": tech_md,
        "client_pack": client_md,
        "coverage": coverage,
        "combined": exec_md + "\n\n---\n\n" + tech_md,
    }


@router.get("/{scan_id}/findings/export.csv")
async def export_scan_findings_csv(scan_id: str, db: AsyncSession = Depends(get_db)):
    from app.knowledge.finding_export import findings_to_csv

    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    if not rows:
        raise HTTPException(404, "No findings")
    payload = [_finding_row_dict(f) for f in rows]
    return PlainTextResponse(findings_to_csv(payload), media_type="text/csv")


@router.get("/{scan_id}/findings/export-groups")
async def export_scan_finding_groups(
    scan_id: str,
    format: str = Query("jira", description="jira | markdown"),
    db: AsyncSession = Depends(get_db),
):
    """One ticket per duplicate group — shared fix for many URLs."""
    from app.knowledge.finding_export import export_groups_jira

    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    if not rows:
        raise HTTPException(404, "No findings")
    target = (await db.execute(select(Target).where(Target.id == scan.target_id))).scalar_one_or_none()
    ctx = None
    if target:
        ctx = {
            "base_url": target.base_url,
            "client_name": getattr(target, "client_name", None),
            "environment": getattr(target, "environment", None),
            "business_context": getattr(target, "business_context", None),
        }
    payload = [_finding_row_dict(f) for f in rows]
    body = export_groups_jira(payload, target_context=ctx)
    return PlainTextResponse(body, media_type="text/markdown; charset=utf-8")


@router.get("/{scan_id}/session-context")
async def get_scan_session_context(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    return (scan.config or {}).get("session_context") or {"roles": [], "hierarchy_hint": None}


@router.get("/{scan_id}/module-guide", response_model=ScanModuleGuideResponse)
async def get_scan_module_guide(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    """Human-readable explanation of each enabled scan module for this run."""
    from app.knowledge.finding_guidance import module_guide_for_config

    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    modules = module_guide_for_config(scan.config or {})
    return {"modules": modules}


@router.get("/{scan_id}/coverage")
async def get_scan_coverage(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    """Coverage honesty score (0–100) + gaps from scan.config / phases."""
    from app.knowledge.coverage_score import build_coverage_report

    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    cached = (scan.config or {}).get("coverage")
    if isinstance(cached, dict) and "score" in cached:
        return cached
    findings = (
        await db.execute(select(Finding).where(Finding.scan_id == scan_id))
    ).scalars().all()
    hints = [
        {
            "evidence": f.evidence or {},
            "category": f.category,
            "title": f.title,
        }
        for f in findings
    ]
    return build_coverage_report(scan.config or {}, phases=scan.phases or {}, findings_hint=hints)


@router.get("/{scan_id}/events", response_model=list[ScanEventResponse])
async def list_scan_events(
    scan_id: str,
    limit: int = 200,
    db: AsyncSession = Depends(get_db),
) -> list[ScanEvent]:
    result = await db.execute(
        select(ScanEvent)
        .where(ScanEvent.scan_id == scan_id)
        .order_by(ScanEvent.created_at.desc())
        .limit(limit)
    )
    return list(reversed(result.scalars().all()))


@router.post(
    "/{scan_id}/events/{event_id}/explain",
    response_model=EventExplainResponse,
)
async def explain_event(
    scan_id: str,
    event_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """RAG + 7B model explanation for one Live scan event."""
    if not settings.ai_enabled():
        raise HTTPException(
            400,
            "AI provider not configured. Set AI_PROVIDER=ollama in .env.",
        )
    event = (
        await db.execute(
            select(ScanEvent).where(
                ScanEvent.id == event_id,
                ScanEvent.scan_id == scan_id,
            )
        )
    ).scalar_one_or_none()
    if not event:
        raise HTTPException(404, "Event not found")

    payload = {
        "event_type": event.event_type,
        "message": event.message,
        "detail": event.detail or {},
        "level": event.level,
    }
    try:
        result = await explain_scan_event(payload)
    except RuntimeError as e:
        raise HTTPException(503, str(e)) from e

    detail = dict(event.detail or {})
    detail["ai_explanation"] = result.get("explanation", "")
    detail["ai_explanation_sources"] = result.get("sources", [])
    event.detail = detail
    await db.commit()

    return result


@router.get("/{scan_id}/transactions", response_model=list[TransactionResponse])
async def list_transactions(
    scan_id: str,
    limit: int = 500,
    db: AsyncSession = Depends(get_db),
) -> list[HttpTransaction]:
    result = await db.execute(
        select(HttpTransaction)
        .where(HttpTransaction.scan_id == scan_id)
        .order_by(HttpTransaction.created_at.desc())
        .limit(limit)
    )
    return list(result.scalars().all())


@router.post("/{scan_id}/credentials")
async def test_credentials(
    scan_id: str,
    req: CredentialTestRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    if not req.approved:
        raise HTTPException(
            403,
            "Credential testing requires explicit human approval (approved=true)",
        )

    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")

    target = (await db.execute(select(Target).where(Target.id == scan.target_id))).scalar_one()
    if target.manual_approval and not req.approved:
        raise HTTPException(403, "Manual approval mode enabled")

    scope = ScopeEnforcer(
        domain=target.domain,
        base_url=target.base_url,
        scope_patterns=target.scope_patterns,
        authorized=target.authorized,
    )
    rate_limiter = RateLimiter(max(target.rate_limit_rps, 0.5))

    passwords = CredentialAuditor.load_wordlist(req.wordlist_path)
    async with ScopedHttpClient(scope, rate_limiter, scan_id=scan_id) as http:
        auditor = CredentialAuditor(
            http,
            req.login_url,
            req.username_field,
            req.password_field,
            approved=True,
        )
        results = await auditor.test_credentials(
            req.usernames, passwords, max_attempts=req.max_attempts
        )

    await AuditService(db).log("credential_test", scan_id=scan_id, details={"attempts": len(results)})
    return {
        "attempts": len(results),
        "results": [
            {"username": r.username, "success": r.success, "lockout": r.lockout_detected}
            for r in results
        ],
    }


@router.get("/{scan_id}/reports/{format}")
async def get_report(
    scan_id: str,
    format: str,
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    if format != "pdf":
        raise HTTPException(400, "Only pdf reports are supported")
    generator = ReportGenerator(db)
    path = await generator.generate(scan_id, format)
    return {"path": path, "format": format}


@router.get("/{scan_id}/reports/{format}/download")
async def download_report(
    scan_id: str,
    format: str,
    db: AsyncSession = Depends(get_db),
) -> FileResponse:
    if format != "pdf":
        raise HTTPException(400, "Only pdf reports are supported")
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    if not result.scalar_one_or_none():
        raise HTTPException(404, "Scan not found")
    generator = ReportGenerator(db)
    path = await generator.generate(scan_id, format)
    return FileResponse(
        Path(path),
        media_type="application/pdf",
        filename=f"webaudit-{scan_id[:8]}.pdf",
    )


@router.post("/{scan_id}/har")
async def import_har(
    scan_id: str,
    upload: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Import Burp/HackBrowser HAR — seed endpoints for IDOR/fuzz (CyberStrike pattern)."""
    from app.har.parser import har_to_endpoints, parse_har

    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    raw = await upload.read()
    entries = parse_har(raw)
    seeded = har_to_endpoints(entries)
    count = 0
    for ep in seeded:
        db.add(
            Endpoint(
                scan_id=scan_id,
                url=ep["url"],
                method=ep["method"],
                discovered_via="har_import",
                tags=ep.get("tags", ["har"]),
                parameters=ep.get("parameters", {}),
                forms=ep.get("forms", []),
            )
        )
        count += 1
    cfg = dict(scan.config or {})
    cfg["har_imported"] = True
    cfg["har_entries"] = len(entries)
    scan.config = cfg
    await db.commit()
    return {"imported_endpoints": count, "har_entries": len(entries)}


@router.post("/{scan_id}/pause")
async def pause_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status not in (ScanStatus.RUNNING, ScanStatus.PENDING):
        raise HTTPException(400, f"Cannot pause scan in status {scan.status.value}")

    scan.status = ScanStatus.PAUSED
    orchestrator = _active_scans.get(scan_id)
    if orchestrator:
        orchestrator.pause()
    await AuditService(db).log("scan_paused", scan_id=scan_id)
    return {"status": "paused", "scan_id": scan_id}


@router.post("/{scan_id}/resume")
async def resume_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict[str, str]:
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status != ScanStatus.PAUSED:
        raise HTTPException(400, "Scan is not paused")

    scan.status = ScanStatus.RUNNING
    orchestrator = _active_scans.get(scan_id)
    if orchestrator:
        orchestrator.resume()
    await AuditService(db).log("scan_resumed", scan_id=scan_id)
    return {"status": "running", "scan_id": scan_id}


@router.websocket("/ws/{scan_id}")
async def scan_websocket(websocket: WebSocket, scan_id: str) -> None:
    await websocket.accept()
    _ws_clients.setdefault(scan_id, []).append(websocket)
    await _broadcast_progress(scan_id)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        pass
    finally:
        if scan_id in _ws_clients and websocket in _ws_clients[scan_id]:
            _ws_clients[scan_id].remove(websocket)


register_scan_broadcast(_broadcast_progress)
register_scan_event_hook(_push_scan_event)
