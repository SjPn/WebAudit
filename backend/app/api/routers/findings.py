"""Findings API."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import (
    AttackChainResponse,
    FindingDuplicateGroup,
    FindingRemediationBlock,
    FindingResponse,
    FindingUpdate,
    ManualFollowupResponse,
    ScanResponse,
    SocBundleResponse,
)
from app.api.retest_service import config_from_finding, create_retest_scan
from app.config import get_settings
from app.knowledge.attack_chain import suggest_attack_chains
from app.knowledge.finding_duplicates import duplicate_group_for_finding
from app.knowledge.finding_checklist import checklist_for_finding
from app.knowledge.finding_export import (
    export_csv_row,
    export_gitlab_markdown,
    export_jira_markdown,
    export_siem_json,
    export_siem_batch,
    findings_to_csv,
)
from app.knowledge.finding_followup_enrich import enrich_followup_async
from app.knowledge.finding_guidance import guidance_for_category
from app.knowledge.finding_observables import extract_observables
from app.knowledge.finding_remediation import remediation_for_finding
from app.knowledge.finding_soc_enrich import enrich_soc_bundle
from app.knowledge.infra_playbooks import hints_for_finding
from app.storage.database import get_db
from app.storage.models import Finding, FindingSeverity, Scan, ScanEvent, Target

router = APIRouter(prefix="/findings", tags=["findings"])

TRIAGE_VALUES = frozenset({"open", "confirmed", "false_positive", "needs_client", "investigating"})


def _finding_dict(f: Finding) -> dict:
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
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


async def _target_context(db: AsyncSession, scan_id: str) -> dict | None:
    scan_res = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = scan_res.scalar_one_or_none()
    if not scan:
        return None
    tgt_res = await db.execute(select(Target).where(Target.id == scan.target_id))
    tgt = tgt_res.scalar_one_or_none()
    if not tgt:
        return None
    return {
        "target_id": tgt.id,
        "base_url": tgt.base_url,
        "client_name": getattr(tgt, "client_name", None),
        "environment": getattr(tgt, "environment", None),
        "business_context": getattr(tgt, "business_context", None),
        "scope_notes": getattr(tgt, "scope_notes", None),
        "roe_restrictions": getattr(tgt, "roe_restrictions", None),
    }


def _har_replay_for_finding(scan_id: str, category: str, config: dict) -> dict[str, str] | None:
    if category.lower() not in ("xss", "dom-xss", "client"):
        return None
    har_path = config.get("har_path")
    if not har_path:
        settings = get_settings()
        candidate = Path(settings.har_dir) / scan_id / "session.har"
        if candidate.is_file():
            har_path = str(candidate)
    if not har_path or not Path(har_path).is_file():
        return None
    return {
        "har_path": har_path,
        "hint": "Импортируйте session.har в Playwright trace viewer или Burp; воспроизведите DOM XSS в браузере.",
        "playwright_hint": f"npx playwright open --har={har_path}",
    }


@router.get("", response_model=list[FindingResponse])
async def list_all_findings(
    severity: str | None = Query(None, description="Filter: critical, high, medium, low, info"),
    confirmed_only: bool = Query(False),
    triage_status: str | None = Query(None),
    limit: int = Query(50, le=200),
    db: AsyncSession = Depends(get_db),
) -> list[Finding]:
    """Global findings index across scans (xalgorix-style dashboard)."""
    q = select(Finding).order_by(Finding.created_at.desc()).limit(limit)
    if severity:
        try:
            sev = FindingSeverity(severity.lower())
            q = q.where(Finding.severity == sev)
        except ValueError:
            raise HTTPException(400, f"Invalid severity: {severity}")
    if triage_status:
        if triage_status not in TRIAGE_VALUES:
            raise HTTPException(400, f"Invalid triage_status: {triage_status}")
        q = q.where(Finding.triage_status == triage_status)
    result = await db.execute(q)
    rows = list(result.scalars().all())
    if confirmed_only:
        rows = [
            f
            for f in rows
            if (f.evidence or {}).get("confirmed") or getattr(f, "triage_status", "") == "confirmed"
        ]
    return rows


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: str, db: AsyncSession = Depends(get_db)) -> Finding:
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    return finding


@router.get("/{finding_id}/manual-followup", response_model=ManualFollowupResponse)
async def get_finding_manual_followup(
    finding_id: str,
    mode: str = Query("pentest", description="pentest | soc"),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Map finding category to METHODOLOGY checklist items for manual testing."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    payload = _finding_dict(finding)
    target = await _target_context(db, finding.scan_id)
    data = checklist_for_finding(payload, target_context=target)
    data = await enrich_followup_async(db, finding, payload, data)
    hints = hints_for_finding(payload)
    if hints:
        data["infra_hints"] = [
            {"id": h.get("id", ""), "title": h.get("title", ""), "commands": h.get("commands") or []}
            for h in hints
        ]
    ev = finding.evidence or {}
    g = ev.get("guidance") or guidance_for_category(finding.category, finding.title)
    if g:
        data["guidance"] = g
    if mode.lower() == "soc":
        scan_res = await db.execute(select(Scan).where(Scan.id == finding.scan_id))
        scan = scan_res.scalar_one_or_none()
        events_res = await db.execute(
            select(ScanEvent).where(ScanEvent.scan_id == finding.scan_id).order_by(ScanEvent.created_at.desc()).limit(200)
        )
        events = [{"message": e.message, "phase": (e.detail or {}).get("phase")} for e in events_res.scalars().all()]
        target = await _target_context(db, finding.scan_id)
        soc = enrich_soc_bundle(payload, scan_id=finding.scan_id, target=target, scan_events=events)
        data["soc"] = soc
    return data


@router.get("/{finding_id}/remediation", response_model=FindingRemediationBlock)
async def get_finding_remediation(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Client-care remediation bundle: fix options, commands, next steps."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    target = await _target_context(db, finding.scan_id)
    return remediation_for_finding(_finding_dict(finding), target_context=target)


@router.get("/{finding_id}/duplicate-group", response_model=FindingDuplicateGroup | None)
async def get_finding_duplicate_group(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    rows = (
        await db.execute(select(Finding).where(Finding.scan_id == finding.scan_id))
    ).scalars().all()
    scan_findings = [_finding_dict(f) for f in rows]
    group = duplicate_group_for_finding(_finding_dict(finding), scan_findings)
    return group


@router.post("/{finding_id}/retest", response_model=ScanResponse)
async def retest_finding(
    finding_id: str,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
) -> Scan:
    """Start a focused retest scan scoped to this finding's URL + attack_type."""
    from app.api.routers.scans import _run_scan

    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    scan_res = await db.execute(select(Scan).where(Scan.id == finding.scan_id))
    scan = scan_res.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    tgt_res = await db.execute(select(Target).where(Target.id == scan.target_id))
    target = tgt_res.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    focused = config_from_finding(finding, target)
    return await create_retest_scan(
        db,
        target=target,
        baseline_scan_id=finding.scan_id,
        retest_urls=focused["retest_urls"],
        background_tasks=background_tasks,
        run_scan_task=_run_scan,
        extra_config={
            "retest_finding_id": finding_id,
            "retest_attack_types": focused["retest_attack_types"],
            "retest_urls": focused["retest_urls"],
        },
    )


@router.get("/{finding_id}/soc", response_model=SocBundleResponse)
async def get_finding_soc(
    finding_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict:
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    payload = _finding_dict(finding)
    events_res = await db.execute(
        select(ScanEvent).where(ScanEvent.scan_id == finding.scan_id).order_by(ScanEvent.created_at.desc()).limit(200)
    )
    events = [{"message": e.message, "phase": (e.detail or {}).get("phase")} for e in events_res.scalars().all()]
    target = await _target_context(db, finding.scan_id)
    bundle = enrich_soc_bundle(payload, scan_id=finding.scan_id, target=target, scan_events=events)
    scan_res = await db.execute(select(Scan).where(Scan.id == finding.scan_id))
    scan = scan_res.scalar_one_or_none()
    cfg = (scan.config or {}) if scan else {}
    har = _har_replay_for_finding(finding.scan_id, finding.category, cfg)
    if har:
        bundle["har_replay"] = har
    return bundle


@router.get("/{finding_id}/observables")
async def get_finding_observables(finding_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    return extract_observables(_finding_dict(finding), scan_id=finding.scan_id)


@router.get("/{finding_id}/export")
async def export_finding(
    finding_id: str,
    format: str = Query("jira", description="jira | gitlab | csv | siem | observables"),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    payload = _finding_dict(finding)
    target = await _target_context(db, finding.scan_id)
    fmt = format.lower()
    if fmt == "jira":
        return PlainTextResponse(
            export_jira_markdown(payload, target_context=target),
            media_type="text/markdown",
        )
    if fmt == "gitlab":
        return PlainTextResponse(
            export_gitlab_markdown(payload, target_context=target),
            media_type="text/markdown",
        )
    if fmt == "csv":
        return PlainTextResponse(findings_to_csv([payload]), media_type="text/csv")
    if fmt == "siem":
        return Response(
            content=export_siem_batch([payload], scan_id=finding.scan_id, target=target),
            media_type="application/json",
        )
    if fmt == "observables":
        return extract_observables(payload, scan_id=finding.scan_id)
    raise HTTPException(400, f"Unknown format: {format}")


@router.patch("/{finding_id}", response_model=FindingResponse)
async def update_finding(
    finding_id: str,
    data: FindingUpdate,
    db: AsyncSession = Depends(get_db),
) -> Finding:
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")

    updates = data.model_dump(exclude_unset=True)
    if "triage_status" in updates:
        ts = updates["triage_status"]
        if ts not in TRIAGE_VALUES:
            raise HTTPException(400, f"Invalid triage_status: {ts}")
        finding.triage_updated_at = datetime.now(timezone.utc)
        if ts == "false_positive":
            finding.false_positive = True
        elif ts == "confirmed":
            finding.false_positive = False

    for field, value in updates.items():
        setattr(finding, field, value)
    return finding


@router.get("/scan/{scan_id}/attack-chains", response_model=list[AttackChainResponse])
async def attack_chains_for_scan(scan_id: str, db: AsyncSession = Depends(get_db)) -> list[dict]:
    result = await db.execute(select(Finding).where(Finding.scan_id == scan_id))
    findings = [_finding_dict(f) for f in result.scalars().all()]
    return suggest_attack_chains(findings)
