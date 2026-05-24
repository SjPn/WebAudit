"""Audit logging service."""

from sqlalchemy.ext.asyncio import AsyncSession

from app.storage.models import AuditLog


class AuditService:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def log(
        self,
        action: str,
        actor: str = "system",
        target_id: str | None = None,
        scan_id: str | None = None,
        details: dict | None = None,
    ) -> AuditLog:
        entry = AuditLog(
            action=action,
            actor=actor,
            target_id=target_id,
            scan_id=scan_id,
            details=details or {},
        )
        self.db.add(entry)
        await self.db.flush()
        return entry
