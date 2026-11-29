"""Register sandboxed AI tool handlers against scan data."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.infra import recon_tools
from app.infra.bridge import sandbox_exec
from app.storage.models import Endpoint, Finding


def register_scan_tools(
    router,
    db: AsyncSession,
    scan_id: str,
    *,
    target_url: str | None = None,
) -> None:
    settings = get_settings()

    async def list_endpoints() -> list[dict]:
        rows = (
            await db.execute(select(Endpoint).where(Endpoint.scan_id == scan_id).limit(50))
        ).scalars().all()
        return [{"url": e.url, "method": e.method, "tags": e.tags} for e in rows]

    async def list_findings(severity: str | None = None) -> list[dict]:
        q = select(Finding).where(Finding.scan_id == scan_id)
        if severity:
            q = q.where(Finding.severity == severity)
        rows = (await db.execute(q.limit(30))).scalars().all()
        return [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "category": f.category,
            }
            for f in rows
        ]

    async def get_finding(finding_id: str) -> dict:
        f = (
            await db.execute(
                select(Finding).where(Finding.id == finding_id, Finding.scan_id == scan_id)
            )
        ).scalar_one_or_none()
        if not f:
            return {"error": "not found"}
        return {
            "id": f.id,
            "title": f.title,
            "severity": f.severity.value,
            "category": f.category,
            "description": f.description,
            "evidence": f.evidence,
        }

    async def prioritize_findings() -> dict:
        rows = (await db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
        order = sorted(
            rows,
            key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
                x.severity.value, 5
            ),
        )
        return {"ordered_ids": [f.id for f in order[:20]]}

    async def suggest_payloads(category: str = "xss") -> dict:
        from app.payloads.catalog import PayloadCatalog, PayloadType

        try:
            pt = PayloadType(category)
        except ValueError:
            return {"payloads": []}
        payloads = PayloadCatalog.get_payloads(pt, safe_mode=True, limit=10)
        return {"category": category, "payloads": [p.value for p in payloads]}

    async def generate_poc_request(finding_id: str) -> dict:
        f = (
            await db.execute(
                select(Finding).where(Finding.id == finding_id, Finding.scan_id == scan_id)
            )
        ).scalar_one_or_none()
        if not f:
            return {"error": "not found"}
        ev = f.evidence or {}
        url = ev.get("url") or ev.get("request_url") or ""
        method = ev.get("method", "GET")
        return {
            "method": method,
            "url": url,
            "curl_hint": f"curl -X {method} '{url}'",
            "reproduction_steps": f.reproduction_steps,
        }

    router.register("list_endpoints", list_endpoints)
    router.register("list_findings", list_findings)
    router.register("get_finding", get_finding)
    router.register("prioritize_findings", prioritize_findings)
    router.register("suggest_payloads", suggest_payloads)
    router.register("generate_poc_request", generate_poc_request)

    if not (settings.infra_sandbox_enabled and settings.infra_ai_tools_enabled):
        return

    base = target_url or ""

    async def _sandbox_exec(command: str) -> dict:
        return await sandbox_exec(command)

    async def _nmap_scan(target: str | None = None) -> dict:
        return await recon_tools.nmap_scan(target or base)

    async def _nuclei_scan(url: str | None = None) -> dict:
        return await recon_tools.nuclei_scan(url or base)

    router.register("sandbox_exec", _sandbox_exec)
    router.register("nmap_scan", _nmap_scan)
    router.register("nuclei_scan", _nuclei_scan)
