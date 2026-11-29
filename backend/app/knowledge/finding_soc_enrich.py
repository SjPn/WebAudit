"""SOC-specific enrichment: WAF correlation, observables, playbooks."""

from __future__ import annotations

from typing import Any

from app.knowledge.finding_confidence import confidence_for_finding
from app.knowledge.finding_observables import extract_observables
from app.knowledge.soc_playbooks import soc_playbook_for_finding
from app.security.taxonomy import TAXONOMY, DEFAULT_TAXONOMY


def apply_waf_correlation(finding: dict[str, Any], scan_events: list[dict] | None = None) -> dict[str, Any]:
    """If WAF detected + timing-only signal, add SOC note."""
    ev = dict(finding.get("evidence") or {})
    anomalies = ev.get("anomalies") if isinstance(ev.get("anomalies"), list) else []
    types = {str(a.get("type")) for a in anomalies}
    waf_detected = False
    if scan_events:
        waf_detected = any(
            "waf" in str(e.get("message", "")).lower() or e.get("phase") == "waf"
            for e in scan_events
        )
    if waf_detected and types <= {"timing_anomaly"}:
        ev["waf_correlation"] = {
            "message": (
                "WAF/CDN обнаружен в скане + только timing_anomaly — "
                "проверьте WAF logs (blocked/delayed) перед IR."
            ),
            "suggested_action": "Снизить приоритет до manual review; искать block events в SIEM.",
        }
    finding = {**finding, "evidence": ev}
    return finding


def enrich_soc_bundle(
    finding: dict[str, Any],
    *,
    scan_id: str | None = None,
    target: dict | None = None,
    scan_events: list[dict] | None = None,
) -> dict[str, Any]:
    f = apply_waf_correlation(finding, scan_events)
    ev = f.get("evidence") or {}
    conf = confidence_for_finding(f, ev)
    cat = str(f.get("category") or "").lower()
    tax = TAXONOMY.get(cat, DEFAULT_TAXONOMY)
    return {
        "confidence": conf,
        "observables": extract_observables(f, scan_id=scan_id),
        "soc_playbook": soc_playbook_for_finding(f),
        "mitre": {
            "technique_id": ev.get("mitre_attack") or tax.get("mitre_id"),
            "technique_name": ev.get("mitre_name") or tax.get("mitre_name"),
            "owasp_wstg": ev.get("owasp_wstg") or tax.get("owasp_wstg"),
        },
        "asset_context": target,
    }
