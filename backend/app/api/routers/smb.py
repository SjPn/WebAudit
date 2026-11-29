"""SMB «Для бизнеса» API — additive health, seal, wizard helpers, monitors."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.scan_options import DEFAULT_THREAT_TYPES
from app.api.schemas import ScanModulesConfig
from app.knowledge.smb_health import build_smb_health, smb_report_markdown
from app.knowledge.owner_remediation import owner_remediation_for_finding
from app.storage.database import get_db
from app.storage.models import Finding, Scan, SmbMonitor, Target

router = APIRouter(prefix="/smb", tags=["smb"])


def _finding_dict(f: Finding) -> dict[str, Any]:
    ev = f.evidence or {}
    return {
        "id": f.id,
        "title": f.title,
        "category": f.category,
        "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
        "description": f.description,
        "evidence": ev,
        "confirmed": bool(ev.get("confirmed")),
        "false_positive": bool(getattr(f, "false_positive", False)),
        "triage_status": getattr(f, "triage_status", None) or "open",
        "reproduction_steps": f.reproduction_steps or [],
    }


class SmbWizardRequest(BaseModel):
    url: str
    authorization_note: str | None = "SMB self-check — authorized owner"
    login_url: str | None = None
    username: str | None = None
    password: str | None = None
    second_username: str | None = None
    second_password: str | None = None


class SmbMonitorCreate(BaseModel):
    target_id: str
    interval_hours: int = Field(default=168, ge=24, le=720)
    notify_email: str | None = None
    enabled: bool = True


@router.get("/scans/{scan_id}/health")
async def smb_scan_health(
    scan_id: str,
    confirmed_only: bool = True,
    db: AsyncSession = Depends(get_db),
) -> dict:
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    findings = [_finding_dict(f) for f in rows]
    health = build_smb_health(
        findings,
        config=scan.config or {},
        phases=scan.phases or {},
        confirmed_only_report=confirmed_only,
    )
    health["scan_id"] = scan_id
    health["target_id"] = scan.target_id
    return health


@router.get("/scans/{scan_id}/report.md")
async def smb_scan_report_md(
    scan_id: str,
    confirmed_only: bool = True,
    db: AsyncSession = Depends(get_db),
):
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    target = (await db.execute(select(Target).where(Target.id == scan.target_id))).scalar_one_or_none()
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    health = build_smb_health(
        [_finding_dict(f) for f in rows],
        config=scan.config or {},
        phases=scan.phases or {},
        confirmed_only_report=confirmed_only,
    )
    md = smb_report_markdown(health, target_url=target.base_url if target else "")
    return PlainTextResponse(md, media_type="text/markdown; charset=utf-8")


@router.get("/scans/{scan_id}/seal")
async def smb_seal(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    health = await smb_scan_health(scan_id, confirmed_only=True, db=db)
    completed = None
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if scan and scan.completed_at:
        completed = scan.completed_at
        if completed.tzinfo is None:
            completed = completed.replace(tzinfo=timezone.utc)
    fresh = True
    if completed:
        fresh = datetime.now(timezone.utc) - completed < timedelta(days=14)
    eligible = bool(health.get("protected_enough") and fresh)
    return {
        "eligible": eligible,
        "fresh": fresh,
        "health_score": health.get("health_score"),
        "label_ru": "WEBAUDIT · проверено" if eligible else None,
        "html_snippet": (
            f'<a href="/smb?scan={scan_id}" title="WEBAUDIT SMB check">'
            f"WEBAUDIT · проверено · {health.get('health_score')}/100</a>"
            if eligible
            else None
        ),
        "note_ru": health.get("seal", {}).get("note_ru"),
        "disclaimer_ru": health.get("disclaimer_ru"),
    }


@router.get("/findings/{finding_id}/owner-remediation")
async def smb_owner_remediation(finding_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    f = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not f:
        raise HTTPException(404, "Finding not found")
    return owner_remediation_for_finding(_finding_dict(f))


@router.post("/wizard/start")
async def smb_wizard_start(
    body: SmbWizardRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """One-click SMB full check: creates target + assurance-like scan."""
    from app.api.routers.scans import _build_scan_config, _start_scan
    from urllib.parse import urlparse

    url = (body.url or "").strip()
    if not url.startswith("http"):
        raise HTTPException(400, "URL must start with http:// or https://")
    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path
    # Upsert-ish: reuse authorized target with same base_url
    existing = (
        await db.execute(select(Target).where(Target.base_url == url.rstrip("/") + "/"))
    ).scalar_one_or_none()
    if not existing:
        existing = (
            await db.execute(select(Target).where(Target.base_url == url))
        ).scalar_one_or_none()
    if existing:
        target = existing
        target.authorized = True
        if body.authorization_note:
            target.authorization_text = body.authorization_note
    else:
        target = Target(
            domain=domain,
            base_url=url if url.endswith("/") else url,
            scope_patterns=["*"],
            authorized=True,
            authorization_text=body.authorization_note,
            safe_mode=True,
        )
        db.add(target)
        await db.flush()

    modules = ScanModulesConfig(
        recon=True,
        dir_discovery=True,
        waf_detect=True,
        crawl=True,
        secrets=True,
        cache_audit=True,
        security=True,
        policy=True,
        api_checks=True,
        extended=True,
        active=True,
        credential_brute=True,
        credential_wordlist="top500",
        infra=False,
        fuzz=True,
        browser=True,
        safe_mode=True,
        confirmed_only=False,
        auth_enabled=bool(body.username and body.password),
        auth_login_url=body.login_url,
        auth_username=body.username,
        auth_password=body.password,
    )
    extra: dict[str, Any] = {
        "scan_profile": "smb",
        "assurance_mode": True,
        "enable_oob": True,
        "enable_smb_checks": True,
        "smb_wizard": True,
        "nuclei_early": False,
        "fuzz_max_seconds": 900,
        "active_max_seconds": 600,
        "max_fuzz_payloads_per_param": 60,
    }
    auth_roles = None
    if body.username and body.password:
        auth_roles = [
            {
                "name": "primary",
                "login_url": body.login_url,
                "username": body.username,
                "password": body.password,
            }
        ]
        if body.second_username and body.second_password:
            auth_roles.append(
                {
                    "name": "secondary",
                    "login_url": body.login_url,
                    "username": body.second_username,
                    "password": body.second_password,
                }
            )
        extra["auth_roles"] = auth_roles

    cfg = _build_scan_config(modules, list(DEFAULT_THREAT_TYPES) + ["idor"], extra)
    if auth_roles:
        cfg["auth_roles"] = auth_roles
        cfg["auth_enabled"] = True
    scan = await _start_scan(db, target, cfg, background_tasks)
    return {"scan_id": scan.id, "target_id": target.id, "status": scan.status.value if hasattr(scan.status, "value") else str(scan.status)}


@router.get("/monitors")
async def list_monitors(db: AsyncSession = Depends(get_db)) -> list[dict]:
    rows = (await db.execute(select(SmbMonitor))).scalars().all()
    return [_monitor_dict(m) for m in rows]


@router.post("/monitors")
async def create_monitor(body: SmbMonitorCreate, db: AsyncSession = Depends(get_db)) -> dict:
    target = (await db.execute(select(Target).where(Target.id == body.target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    now = datetime.now(timezone.utc)
    mon = SmbMonitor(
        target_id=body.target_id,
        enabled=body.enabled,
        interval_hours=body.interval_hours,
        notify_email=body.notify_email,
        next_run_at=now + timedelta(hours=body.interval_hours),
        config={"scan_profile": "smb"},
    )
    db.add(mon)
    await db.flush()
    return _monitor_dict(mon)


@router.delete("/monitors/{monitor_id}")
async def delete_monitor(monitor_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    mon = (await db.execute(select(SmbMonitor).where(SmbMonitor.id == monitor_id))).scalar_one_or_none()
    if not mon:
        raise HTTPException(404, "Monitor not found")
    await db.delete(mon)
    return {"deleted": True}


def _monitor_dict(m: SmbMonitor) -> dict:
    return {
        "id": m.id,
        "target_id": m.target_id,
        "enabled": m.enabled,
        "interval_hours": m.interval_hours,
        "notify_email": m.notify_email,
        "last_scan_id": m.last_scan_id,
        "last_run_at": m.last_run_at.isoformat() if m.last_run_at else None,
        "next_run_at": m.next_run_at.isoformat() if m.next_run_at else None,
        "last_health_score": m.last_health_score,
    }
