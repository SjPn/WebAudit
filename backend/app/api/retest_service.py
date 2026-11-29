"""Shared retest scan creation."""

from __future__ import annotations

from fastapi import BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.scan_options import DEFAULT_THREAT_TYPES
from app.auth.audit import AuditService
from app.storage.models import Finding, Scan, Target

# Map evidence.attack_type → fuzz/threat keys when retesting a single finding.
_ATTACK_TO_THREATS: dict[str, list[str]] = {
    "xss_active": ["xss"],
    "stored_xss": ["xss"],
    "dom_xss": ["xss"],
    "sqli_active": ["sqli"],
    "sqli": ["sqli"],
    "lfi": ["lfi", "path_traversal"],
    "path_traversal": ["lfi", "path_traversal"],
    "ssrf": ["ssrf"],
    "ssti": ["ssti"],
    "open_redirect": ["open_redirect"],
    "idor": ["idor"],
    "csrf": ["csrf"],
    "cors": ["cors"],
    "auth_bypass": ["auth_bypass"],
}


async def create_retest_scan(
    db: AsyncSession,
    *,
    target: Target,
    baseline_scan_id: str,
    retest_urls: list[str],
    background_tasks: BackgroundTasks,
    run_scan_task,
    extra_config: dict | None = None,
) -> Scan:
    """Create a focused retest scan (optionally scoped to specific URLs / attack types)."""
    config: dict = {
        "retest_from_scan_id": baseline_scan_id,
        "retest_urls": retest_urls[:200],
        "retest_mode": True,
        "enable_crawl": False,
        "enable_dir_discovery": False,
        "enable_infra": False,
        "enable_fuzz": True,
        "enable_security": True,
        "enable_policy": True,
        "enable_api_checks": True,
        "safe_mode": True,
        "threat_types": DEFAULT_THREAT_TYPES,
        **(extra_config or {}),
    }
    # Prefer scoped threat_types when retest_attack_types present
    attack_types = config.get("retest_attack_types") or []
    if attack_types and not (extra_config or {}).get("threat_types"):
        threats: list[str] = []
        for at in attack_types:
            threats.extend(_ATTACK_TO_THREATS.get(str(at).lower(), []))
            # Also keep raw category-like tokens
            tok = str(at).lower().replace("_active", "")
            if tok in DEFAULT_THREAT_TYPES and tok not in threats:
                threats.append(tok)
        if threats:
            config["threat_types"] = list(dict.fromkeys(threats))
    scan = Scan(target_id=target.id, config=config)
    db.add(scan)
    await AuditService(db).log(
        "scan_retest_started",
        scan_id=scan.id,
        target_id=target.id,
    )
    await db.flush()
    scan_id = scan.id
    await db.commit()
    await db.refresh(scan)
    background_tasks.add_task(run_scan_task, scan_id)
    return scan


def urls_from_finding(finding: Finding, target: Target | None = None) -> list[str]:
    ev = finding.evidence or {}
    urls: list[str] = []
    for key in ("request_url", "url", "view_url"):
        u = ev.get(key)
        if u and str(u) not in urls:
            urls.append(str(u))
    if not urls and target:
        urls.append(target.base_url)
    return urls


def attack_types_from_finding(finding: Finding) -> list[str]:
    """Extract attack_type / category hints for focused retest config."""
    ev = finding.evidence or {}
    out: list[str] = []
    for key in ("attack_type", "payload_type", "probe"):
        v = ev.get(key)
        if v and str(v) not in out:
            out.append(str(v))
    cat = getattr(finding, "category", None) or ""
    if cat and str(cat) not in out:
        out.append(str(cat))
    return out[:10]


def config_from_finding(finding: Finding, target: Target | None = None) -> dict:
    """Build retest_urls + retest_attack_types from a single finding."""
    return {
        "retest_urls": urls_from_finding(finding, target)[:200],
        "retest_attack_types": attack_types_from_finding(finding),
        "retest_finding_id": finding.id,
    }
