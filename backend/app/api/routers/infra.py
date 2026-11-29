"""Infra tool API — Kali sandbox (authorized scans only)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.schemas import InfraExecRequest, InfraToolRequest
from app.config import get_settings
from app.infra import recon_tools
from app.api.scan_activity import emit_scan_event
from app.infra.activity import infra_tool_activity
from app.infra.bridge import sandbox_exec
from app.knowledge.infra_playbooks import load_infra_playbooks
from app.storage.database import get_db
from app.storage.models import Scan, Target

router = APIRouter(prefix="/scans", tags=["infra"])
settings = get_settings()


async def _scan_target(db: AsyncSession, scan_id: str) -> tuple[Scan, Target]:
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    target = (await db.execute(select(Target).where(Target.id == scan.target_id))).scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    return scan, target


async def _log_infra_activity(
    db: AsyncSession,
    scan_id: str,
    *,
    tool: str,
    command: str,
    result: dict,
    message: str,
) -> None:
    detail = infra_tool_activity(tool=tool, command=command, result=result, step=message)
    await emit_scan_event(db, scan_id, "infra", message, detail=detail, commit=True)


@router.get("/{scan_id}/infra/playbooks")
async def get_infra_playbooks(scan_id: str, db: AsyncSession = Depends(get_db)) -> dict:
    await _scan_target(db, scan_id)
    return load_infra_playbooks()


@router.post("/{scan_id}/infra/exec")
async def infra_exec(
    scan_id: str,
    body: InfraExecRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Run arbitrary shell command in Kali sandbox (blocklist applies)."""
    if not settings.infra_sandbox_enabled:
        raise HTTPException(503, "Infra sandbox disabled (INFRA_SANDBOX_ENABLED)")
    _, target = await _scan_target(db, scan_id)
    result = await sandbox_exec(body.command)
    result["target"] = target.base_url
    result["command"] = body.command
    await _log_infra_activity(
        db,
        scan_id,
        tool="shell",
        command=body.command,
        result=result,
        message="Ручная команда (Kali)",
    )
    return result


@router.post("/{scan_id}/infra/tool")
async def infra_tool(
    scan_id: str,
    body: InfraToolRequest,
    db: AsyncSession = Depends(get_db),
) -> dict:
    if not settings.infra_sandbox_enabled:
        raise HTTPException(503, "Infra sandbox disabled")
    _, target = await _scan_target(db, scan_id)
    url = target.base_url
    tool = body.tool.lower().strip()
    if tool == "nmap":
        out = await recon_tools.nmap_scan(url, profile=body.profile or "default")
    elif tool == "nuclei":
        out = await recon_tools.nuclei_scan(url)
    elif tool == "sqlmap":
        out = await recon_tools.sqlmap_probe(url)
    elif tool in ("msf", "metasploit"):
        out = await recon_tools.msf_auxiliary_http(url)
    elif tool in ("crackmapexec", "cme", "smb"):
        out = await recon_tools.crackmapexec_smb(url)
    else:
        raise HTTPException(400, f"Unknown tool: {body.tool}")
    out["scan_id"] = scan_id
    await _log_infra_activity(
        db,
        scan_id,
        tool=out.get("tool") or tool,
        command=out.get("command") or tool,
        result=out,
        message=f"{tool} — ручной запуск",
    )
    return out
