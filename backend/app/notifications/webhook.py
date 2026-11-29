"""Discord / SOAR webhook notifications for critical findings."""

import httpx

from app.config import get_settings
from app.knowledge.finding_confidence import confidence_for_finding
from app.knowledge.finding_export import export_siem_json
from app.knowledge.finding_remediation import remediation_for_finding
from app.logging_config import get_logger

logger = get_logger(__name__)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _should_notify_finding(
    *,
    severity: str,
    min_sev: str,
    triage_status: str | None,
    confirmed_only: bool,
    evidence: dict | None,
) -> bool:
    if SEVERITY_ORDER.get(severity.lower(), 0) < SEVERITY_ORDER.get(min_sev, 3):
        return False
    if not confirmed_only:
        return True
    if triage_status == "confirmed":
        return True
    if (evidence or {}).get("confirmed"):
        return True
    conf = confidence_for_finding({"triage_status": triage_status}, evidence or {})
    return conf.get("level") == "confirmed"


def _caring_snippet(
    finding_payload: dict,
    *,
    target_url: str,
) -> str:
    rem = remediation_for_finding(
        finding_payload,
        target_context={"base_url": target_url},
    )
    fix = (rem.get("fix_options") or [{}])[0]
    lines = [
        f"**Как помочь команде:** {rem.get('priority_ru', '')[:200]}",
    ]
    if fix.get("title"):
        lines.append(f"**Первый шаг:** {fix.get('title')}")
    if fix.get("owner_role"):
        lines.append(f"**Кто:** {fix.get('owner_role')}")
    if rem.get("sla_ru"):
        lines.append(f"**{rem['sla_ru']}**")
    return "\n".join(lines)


async def notify_scan_complete(
    *,
    scan_id: str,
    target_url: str,
    status: str,
    findings_count: int,
    critical: int,
    high: int,
) -> None:
    settings = get_settings()
    webhook = settings.discord_webhook
    if not webhook:
        return
    content = (
        f"**WEBAUDIT scan finished** — `{status}`\n"
        f"**Target:** {target_url}\n"
        f"**Findings:** {findings_count} (critical: {critical}, high: {high})\n"
        f"Scan: `{scan_id}`"
    )
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.post(webhook, json={"content": content[:1900]})
    except Exception as e:
        logger.warning("webhook_scan_complete_failed", error=str(e))


async def notify_finding(
    *,
    scan_id: str,
    target_url: str,
    title: str,
    severity: str,
    description: str,
    proof: str | None = None,
    finding_id: str | None = None,
    category: str | None = None,
    triage_status: str | None = None,
    evidence: dict | None = None,
) -> None:
    settings = get_settings()
    min_sev = settings.discord_min_severity.lower()
    confirmed_only = settings.webhook_confirmed_only

    if not _should_notify_finding(
        severity=severity,
        min_sev=min_sev,
        triage_status=triage_status,
        confirmed_only=confirmed_only,
        evidence=evidence,
    ):
        return

    finding_payload = {
        "id": finding_id,
        "title": title,
        "severity": severity,
        "category": category,
        "description": description,
        "triage_status": triage_status or "open",
        "evidence": evidence or {},
    }
    siem = export_siem_json(
        finding_payload,
        scan_id=scan_id,
        target={"base_url": target_url},
    )

    soar = settings.soar_webhook
    if soar:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                await client.post(soar, json=siem)
        except Exception as e:
            logger.warning("soar_webhook_failed", error=str(e))

    webhook = settings.discord_webhook
    if not webhook:
        return

    conf = siem.get("confidence_level", "unconfirmed")
    caring = _caring_snippet(finding_payload, target_url=target_url)
    content = (
        f"**WEBAUDIT** — `{severity.upper()}` (`{conf}`)\n"
        f"**Target:** {target_url}\n"
        f"**Finding:** {title}\n"
        f"{description[:400]}\n\n"
        f"{caring}\n"
    )
    if siem.get("why_not_100") and conf != "confirmed":
        content += f"\n*Почему не 100%:* {str(siem['why_not_100'])[:300]}\n"
    if proof:
        content += f"**Proof:** {proof[:200]}\n"
    content += f"Scan: `{scan_id}`"
    if finding_id:
        content += f" | Finding: `{finding_id}`"

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            await client.post(webhook, json={"content": content[:1900]})
    except Exception as e:
        logger.warning("webhook_failed", error=str(e))
