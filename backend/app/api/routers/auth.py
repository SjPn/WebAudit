"""Authorization acknowledgement API."""

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import AuthorizationAck
from app.auth.audit import AuditService
from app.storage.database import get_db
from app.storage.models import Target

router = APIRouter(prefix="/auth", tags=["auth"])

AUTHORIZATION_BANNER = """
╔══════════════════════════════════════════════════════════════════╗
║  WEBAUDIT — AUTHORIZED SECURITY TESTING PLATFORM ONLY           ║
║  You must have explicit written authorization to test targets.  ║
║  Unauthorized access is illegal. Scope is strictly enforced.    ║
╚══════════════════════════════════════════════════════════════════╝
"""


@router.get("/banner")
async def get_authorization_banner() -> dict[str, str]:
    return {"banner": AUTHORIZATION_BANNER.strip()}


@router.post("/acknowledge/{target_id}")
async def acknowledge_authorization(
    target_id: str,
    ack: AuthorizationAck,
    db: AsyncSession = Depends(get_db),
) -> dict:
    if not ack.acknowledged:
        raise HTTPException(400, "Authorization must be explicitly acknowledged")

    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")

    target.authorized = True
    target.authorization_text = ack.authorization_text
    target.authorized_at = datetime.now(timezone.utc)

    await AuditService(db).log(
        "authorization_acknowledged",
        actor=ack.actor,
        target_id=target_id,
        details={"text_length": len(ack.authorization_text)},
    )

    return {
        "status": "authorized",
        "target_id": target_id,
        "authorized_at": target.authorized_at.isoformat(),
    }
