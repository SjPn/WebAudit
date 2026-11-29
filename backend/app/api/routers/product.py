"""Best-product additive APIs: SARIF, Postman, coverage map, compliance, agentic, clients, fixes."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.postman_import import parse_postman_collection
from app.knowledge.agentic_loop import build_agentic_retest_options, plan_followups
from app.knowledge.asm_monitor import discover_subdomains_crtsh, host_from_url
from app.knowledge.compliance_packs import build_compliance_status
from app.knowledge.coverage_map import build_coverage_map
from app.knowledge.fix_recipes import recipes_for_findings, try_apply_cloudflare_headers
from app.knowledge.sarif_export import findings_to_sarif, sarif_gate_failed
from app.knowledge.smb_health import build_smb_health
from app.storage.database import get_db
from app.storage.models import Endpoint, Finding, Scan, Target

router = APIRouter(prefix="/product", tags=["product"])


def _finding_dict(f: Finding) -> dict[str, Any]:
    ev = f.evidence or {}
    return {
        "id": f.id,
        "title": f.title,
        "category": f.category,
        "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
        "description": f.description,
        "url": ev.get("url") or getattr(f, "url", None),
        "evidence": ev,
        "confirmed": bool(ev.get("confirmed")),
        "false_positive": bool(getattr(f, "false_positive", False)),
        "triage_status": getattr(f, "triage_status", None) or "open",
        "reproduction_steps": f.reproduction_steps or [],
    }


async def _scan_findings(db: AsyncSession, scan_id: str) -> tuple[Scan, list[dict]]:
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
    return scan, [_finding_dict(f) for f in rows]


@router.get("/scans/{scan_id}/sarif")
async def scan_sarif(
    scan_id: str,
    confirmed_only: bool = True,
    db: AsyncSession = Depends(get_db),
):
    _, findings = await _scan_findings(db, scan_id)
    sarif = findings_to_sarif(findings, confirmed_only=confirmed_only)
    failed = sarif_gate_failed(sarif)
    return JSONResponse(
        sarif,
        headers={"X-WEBAUDIT-Gate-Failed": "true" if failed else "false"},
    )


@router.get("/scans/{scan_id}/sarif/gate")
async def scan_sarif_gate(
    scan_id: str,
    confirmed_only: bool = True,
    db: AsyncSession = Depends(get_db),
) -> dict:
    _, findings = await _scan_findings(db, scan_id)
    sarif = findings_to_sarif(findings, confirmed_only=confirmed_only)
    failed = sarif_gate_failed(sarif)
    return {
        "failed": failed,
        "result_count": len((sarif.get("runs") or [{}])[0].get("results") or []),
        "exit_code_hint": 1 if failed else 0,
        "note_ru": "В CI: скачайте SARIF и падайте job если failed=true",
    }


@router.get("/scans/{scan_id}/coverage-map")
async def scan_coverage_map(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    scan, findings = await _scan_findings(db, scan_id)
    if isinstance((scan.config or {}).get("coverage_map"), dict):
        m = dict(scan.config["coverage_map"])
        m["from_cache"] = True
        return m
    eps = (await db.execute(select(Endpoint).where(Endpoint.scan_id == scan_id))).scalars().all()
    return build_coverage_map(endpoints=list(eps), config=scan.config or {}, findings=findings)


@router.get("/scans/{scan_id}/compliance")
async def scan_compliance(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    _, findings = await _scan_findings(db, scan_id)
    return build_compliance_status(findings)


@router.get("/scans/{scan_id}/agentic-plan")
async def scan_agentic_plan(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    _, findings = await _scan_findings(db, scan_id)
    plans = plan_followups(findings)
    return {"plans": plans, "count": len(plans)}


@router.post("/findings/{finding_id}/agentic-retest")
async def finding_agentic_retest(finding_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    f = (await db.execute(select(Finding).where(Finding.id == finding_id))).scalar_one_or_none()
    if not f:
        raise HTTPException(404, "Finding not found")
    opts = build_agentic_retest_options(_finding_dict(f))
    return {"retest_options": opts, "finding_id": finding_id}


@router.get("/scans/{scan_id}/fix-recipes")
async def scan_fix_recipes(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    _, findings = await _scan_findings(db, scan_id)
    return {"recipes": recipes_for_findings(findings)}


class CloudflareApplyBody(BaseModel):
    zone_id: str | None = None


@router.post("/fixes/cloudflare-headers")
async def apply_cloudflare_headers(body: CloudflareApplyBody | None = None) -> dict:
    return await try_apply_cloudflare_headers(zone_id=(body.zone_id if body else None))


class PostmanImportBody(BaseModel):
    collection: dict[str, Any]
    base_url: str | None = None
    target_id: str | None = None


@router.post("/import/postman")
async def import_postman(body: PostmanImportBody, db: AsyncSession = Depends(get_db)) -> dict:
    parsed = parse_postman_collection(body.collection, base_url=body.base_url)
    if body.target_id:
        target = (
            await db.execute(select(Target).where(Target.id == body.target_id))
        ).scalar_one_or_none()
        if not target:
            raise HTTPException(404, "Target not found")
        # Stash seeds on target notes / we use a soft field via authorization_text no —
        # store under a JSON-friendly approach: return seeds for scan config
        parsed["target_id"] = body.target_id
        parsed["hint_ru"] = "Передайте crawl_seed_urls в следующем scan config"
    return parsed


@router.get("/asm/subdomains")
async def asm_subdomains(url: str, limit: int = 40) -> dict:
    host = host_from_url(url) or url
    names = await discover_subdomains_crtsh(host, limit=limit)
    return {"host": host, "subdomains": names, "count": len(names)}


@router.post("/cms/sync")
async def cms_sync() -> dict:
    from app.knowledge.cms_cve_sync import sync_wordpress_plugins

    return await sync_wordpress_plugins()


@router.get("/clients")
async def list_clients(db: AsyncSession = Depends(get_db)) -> dict:
    """Agency multi-client lite: group targets by client_name."""
    rows = (await db.execute(select(Target))).scalars().all()
    by_client: dict[str, list[dict]] = {}
    for t in rows:
        key = (t.client_name or "unassigned").strip() or "unassigned"
        by_client.setdefault(key, []).append(
            {
                "id": t.id,
                "domain": t.domain,
                "base_url": t.base_url,
                "authorized": t.authorized,
                "client_name": t.client_name,
            }
        )
    return {
        "clients": [
            {"client_name": k, "targets": v, "count": len(v)} for k, v in sorted(by_client.items())
        ],
        "total_targets": len(rows),
    }


class ClientAssignBody(BaseModel):
    client_name: str = Field(..., min_length=1, max_length=255)


@router.patch("/targets/{target_id}/client")
async def assign_client(
    target_id: str, body: ClientAssignBody, db: AsyncSession = Depends(get_db)
) -> dict:
    t = (await db.execute(select(Target).where(Target.id == target_id))).scalar_one_or_none()
    if not t:
        raise HTTPException(404, "Target not found")
    t.client_name = body.client_name.strip()
    await db.commit()
    return {"id": t.id, "client_name": t.client_name}


@router.get("/scans/{scan_id}/proof-pack")
async def proof_pack(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    """Proof-first bundle for SMB / client report."""
    scan, findings = await _scan_findings(db, scan_id)
    health = build_smb_health(
        findings,
        config=scan.config or {},
        phases=scan.phases or {},
        confirmed_only_report=True,
    )
    return {
        "health_score": health.get("health_score"),
        "protected_enough": health.get("protected_enough"),
        "proofs": health.get("proofs") or [],
        "confirmed_only": True,
        "coverage_map": (scan.config or {}).get("coverage_map"),
    }
