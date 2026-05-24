"""Target creation helpers."""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.url_helpers import parse_target_url
from app.storage.models import Target


async def get_or_create_target(db: AsyncSession, url: str, safe_mode: bool = True) -> Target:
    domain, base_url = parse_target_url(url)
    result = await db.execute(select(Target).where(Target.domain == domain))
    target = result.scalar_one_or_none()
    if target:
        target.base_url = base_url
        target.authorized = True
        target.safe_mode = safe_mode
        target.manual_approval = False
        return target
    target = Target(
        domain=domain,
        base_url=base_url,
        scope_patterns=["*"],
        authorized=True,
        authorization_text="local-operator",
        authorized_at=datetime.now(timezone.utc),
        safe_mode=safe_mode,
        manual_approval=False,
    )
    db.add(target)
    await db.flush()
    return target
