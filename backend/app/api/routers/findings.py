"""Findings API."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import FindingResponse, FindingUpdate, ManualFollowupResponse
from app.knowledge.finding_checklist import checklist_for_finding
from app.storage.database import get_db
from app.storage.models import Finding, FindingSeverity

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=list[FindingResponse])
async def list_all_findings(
    severity: str | None = Query(None, description="Filter: critical, high, medium, low, info"),
    confirmed_only: bool = Query(False),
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
    result = await db.execute(q)
    rows = list(result.scalars().all())
    if confirmed_only:
        rows = [f for f in rows if (f.evidence or {}).get("confirmed")]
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
    finding_id: str, db: AsyncSession = Depends(get_db)
) -> dict:
    """Map finding category to METHODOLOGY checklist items for manual testing."""
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(404, "Finding not found")
    payload = {
        "title": finding.title,
        "category": finding.category,
        "description": finding.description,
    }
    return checklist_for_finding(payload)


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

    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(finding, field, value)
    return finding
