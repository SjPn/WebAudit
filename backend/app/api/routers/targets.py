"""Target management API."""

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import TargetBulkDeleteRequest, TargetCreate, TargetResponse, TargetUpdate
from app.api.target_service import get_or_create_target
from app.api.url_helpers import parse_target_url
from app.auth.audit import AuditService
from app.auth.scope import ScopeEnforcer
from app.storage.database import get_db
from app.storage.models import Scan, Target

router = APIRouter(prefix="/targets", tags=["targets"])


def _resolve_target_fields(data: TargetCreate) -> tuple[str, str]:
    if data.url:
        return parse_target_url(data.url)
    if data.domain and data.base_url:
        domain = ScopeEnforcer.normalize_domain(data.domain)
        base_url = data.base_url.rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            raise HTTPException(400, "base_url must start with http:// or https://")
        return domain, base_url
    raise HTTPException(400, "Provide 'url' or both 'domain' and 'base_url'")


@router.get("", response_model=list[TargetResponse])
async def list_targets(
    authorized_only: bool = Query(False, description="Only targets marked authorized"),
    db: AsyncSession = Depends(get_db),
) -> list[Target]:
    q = select(Target).order_by(Target.created_at.desc())
    if authorized_only:
        q = q.where(Target.authorized.is_(True))
    result = await db.execute(q)
    return list(result.scalars().all())


@router.post("", response_model=TargetResponse, status_code=201)
async def create_target(
    data: TargetCreate,
    db: AsyncSession = Depends(get_db),
) -> Target:
    domain, base_url = _resolve_target_fields(data)
    target = await get_or_create_target(db, base_url, data.safe_mode)
    await AuditService(db).log("target_created", target_id=target.id, details={"domain": domain})
    return target


@router.get("/{target_id}", response_model=TargetResponse)
async def get_target(target_id: str, db: AsyncSession = Depends(get_db)) -> Target:
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    return target


@router.patch("/{target_id}", response_model=TargetResponse)
async def update_target(
    target_id: str,
    data: TargetUpdate,
    db: AsyncSession = Depends(get_db),
) -> Target:
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")

    for field, value in data.model_dump(exclude_unset=True).items():
        setattr(target, field, value)

    await AuditService(db).log("target_updated", target_id=target_id)
    return target


@router.delete("/{target_id}", status_code=204)
async def delete_target(target_id: str, db: AsyncSession = Depends(get_db)) -> None:
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    await db.delete(target)
    await AuditService(db).log("target_deleted", target_id=target_id)


@router.post("/bulk-delete")
async def bulk_delete_targets(
    data: TargetBulkDeleteRequest,
    db: AsyncSession = Depends(get_db),
) -> dict[str, int]:
    """Delete test/junk targets. Default: unauthorized targets with no scans."""
    q = select(Target)
    if data.ids:
        q = q.where(Target.id.in_(data.ids))
    if data.unauthorized_only:
        q = q.where(Target.authorized.is_(False))
    result = await db.execute(q)
    targets = list(result.scalars().all())
    deleted = 0
    skipped = 0
    for target in targets:
        if data.without_scans_only:
            scan_count = await db.scalar(
                select(func.count()).select_from(Scan).where(Scan.target_id == target.id)
            )
            if scan_count and scan_count > 0:
                skipped += 1
                continue
        await db.delete(target)
        deleted += 1
    if deleted:
        await AuditService(db).log("targets_bulk_deleted", details={"deleted": deleted, "skipped": skipped})
    return {"deleted": deleted, "skipped": skipped}
