"""Target management API."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import TargetCreate, TargetResponse, TargetUpdate
from app.api.target_service import get_or_create_target
from app.api.url_helpers import parse_target_url
from app.auth.audit import AuditService
from app.auth.scope import ScopeEnforcer
from app.storage.database import get_db
from app.storage.models import Target

router = APIRouter(prefix="/targets", tags=["targets"])


def _resolve_target_fields(data: TargetCreate) -> tuple[str, str]:
    if data.url:
        return parse_target_url(data.url)
    if data.domain and data.base_url:
        from app.auth.scope import ScopeEnforcer
        domain = ScopeEnforcer.normalize_domain(data.domain)
        base_url = data.base_url.rstrip("/")
        if not base_url.startswith(("http://", "https://")):
            raise HTTPException(400, "base_url must start with http:// or https://")
        return domain, base_url
    raise HTTPException(400, "Provide 'url' or both 'domain' and 'base_url'")


@router.get("", response_model=list[TargetResponse])
async def list_targets(db: AsyncSession = Depends(get_db)) -> list[Target]:
    result = await db.execute(select(Target).order_by(Target.created_at.desc()))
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
