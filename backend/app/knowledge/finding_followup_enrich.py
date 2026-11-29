"""Enrich manual follow-up API/PDF payload with confidence, diff, HTTP link, PoC."""

from __future__ import annotations

from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.knowledge.finding_confidence import confidence_for_finding
from app.knowledge.finding_poc import build_poc_markdown, format_burp_request
from app.knowledge.finding_response_diff import response_diff_from_evidence
from app.knowledge.finding_transaction import find_transaction_for_finding


def enrich_followup_sync(finding: dict[str, Any], data: dict[str, Any]) -> dict[str, Any]:
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}
    confidence = confidence_for_finding(finding, ev)
    response_diff = response_diff_from_evidence(ev)
    data["confidence"] = confidence
    data["response_diff"] = response_diff
    data["poc_markdown"] = build_poc_markdown(
        finding,
        concrete_steps=data.get("concrete_steps"),
        response_diff=response_diff,
        confidence=confidence,
    )
    return data


async def enrich_followup_async(
    db: AsyncSession,
    finding_row: Any,
    finding: dict[str, Any],
    data: dict[str, Any],
) -> dict[str, Any]:
    data = enrich_followup_sync(finding, data)
    ev = finding.get("evidence") or {}
    scan_id = getattr(finding_row, "scan_id", None) or finding.get("scan_id")
    if scan_id:
        data["scan_id"] = scan_id
        tx = await find_transaction_for_finding(db, scan_id, ev if isinstance(ev, dict) else {})
        if tx:
            data["http_link"] = {
                "scan_id": scan_id,
                "transaction_id": tx.id,
                "label": f"{tx.request_method} {tx.request_url[:120]}",
            }
            data["burp_request"] = format_burp_request(tx)
    return data
