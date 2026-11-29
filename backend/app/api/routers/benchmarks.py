from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.knowledge.benchmark_validate import (
    default_catalog_path,
    get_portal,
    load_benchmark_catalog,
    validate_portal_findings,
)
from app.storage.database import get_db
from app.storage.models import Finding, Scan

router = APIRouter(prefix="/benchmarks", tags=["benchmarks"])


@router.get("")
async def list_benchmark_portals() -> dict[str, Any]:
    catalog = load_benchmark_catalog()
    portals = []
    for p in catalog.get("portals", []):
        portals.append(
            {
                "id": p.get("id"),
                "name": p.get("name"),
                "url": p.get("url"),
                "kind": p.get("kind"),
                "optional": bool(p.get("optional")),
                "tags": p.get("tags") or [],
                "authorization_note": p.get("authorization_note"),
                "reference": p.get("reference"),
                "expected_signal_count": len(p.get("expected_signals") or []),
                "forbidden_signal_count": len(p.get("forbidden_signals") or []),
            }
        )
    return {
        "version": catalog.get("version"),
        "description": catalog.get("description"),
        "catalog_path": str(default_catalog_path()),
        "portals": portals,
    }


@router.get("/{portal_id}")
async def get_benchmark_portal(portal_id: str) -> dict[str, Any]:
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, portal_id)
    if not portal:
        raise HTTPException(404, "Benchmark portal not found")
    return portal


@router.post("/{portal_id}/validate/{scan_id}")
async def validate_scan_against_portal(
    portal_id: str,
    scan_id: str,
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, portal_id)
    if not portal:
        raise HTTPException(404, "Benchmark portal not found")

    scan_result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = scan_result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")

    findings_result = await db.execute(select(Finding).where(Finding.scan_id == scan_id))
    findings_db = list(findings_result.scalars().all())
    findings = [
        {
            "id": f.id,
            "title": f.title,
            "category": f.category,
            "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
            "description": f.description,
            "evidence": f.evidence or {},
            "false_positive": f.false_positive,
            "triage_status": f.triage_status,
        }
        for f in findings_db
    ]

    result = validate_portal_findings(portal, findings)
    result["scan_id"] = scan_id
    result["scan_status"] = scan.status.value if hasattr(scan.status, "value") else str(scan.status)
    return result
