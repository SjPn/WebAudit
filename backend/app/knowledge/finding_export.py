"""Export findings to ticket systems, CSV, SIEM JSON."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from app.knowledge.finding_confidence import confidence_for_finding
from app.knowledge.finding_observables import extract_observables
from app.knowledge.finding_poc import build_poc_markdown
from app.knowledge.finding_remediation import remediation_for_finding, remediation_markdown


def _assignee_line(finding: dict[str, Any], target_context: dict | None) -> str:
    rem = remediation_for_finding(finding, target_context=target_context)
    assignee = rem.get("suggested_assignee") or "Разработка"
    return f"*Suggested assignee:* {assignee}\n"


def export_jira_markdown(
    finding: dict[str, Any],
    poc: str | None = None,
    *,
    target_context: dict | None = None,
) -> str:
    sev = finding.get("severity", "medium").upper()
    poc = poc or build_poc_markdown(finding)
    rem = remediation_markdown(finding, target_context=target_context).replace(
        "## ", "h3. "
    ).replace("### ", "h4. ").replace("```", "{code}")
    return (
        f"h2. [{sev}] {finding.get('title')}\n\n"
        f"*Category:* {finding.get('category')}\n"
        f"*Triage:* {finding.get('triage_status', 'open')}\n"
        f"{_assignee_line(finding, target_context)}"
        f"\n{finding.get('description', '')}\n\n"
        f"h3. PoC / verification\n\n"
        f"{{code}}\n{poc[:8000]}\n{{code}}\n\n"
        f"{rem[:8000]}\n"
    )


def export_gitlab_markdown(
    finding: dict[str, Any],
    poc: str | None = None,
    *,
    target_context: dict | None = None,
) -> str:
    sev = finding.get("severity", "medium").upper()
    poc = poc or build_poc_markdown(finding)
    rem = remediation_markdown(finding, target_context=target_context)
    return (
        f"## [{sev}] {finding.get('title')}\n\n"
        f"**Category:** {finding.get('category')}  \n"
        f"**Triage:** {finding.get('triage_status', 'open')}  \n"
        f"{_assignee_line(finding, target_context).replace('*', '**')}\n"
        f"{finding.get('description', '')}\n\n"
        f"### PoC\n\n```\n{poc[:8000]}\n```\n\n"
        f"{rem}\n"
    )


def export_csv_row(finding: dict[str, Any]) -> dict[str, str]:
    ev = finding.get("evidence") or {}
    rem = remediation_for_finding(finding)
    return {
        "id": str(finding.get("id", "")),
        "title": str(finding.get("title", "")),
        "severity": str(finding.get("severity", "")),
        "category": str(finding.get("category", "")),
        "triage_status": str(finding.get("triage_status", "open")),
        "url": str(ev.get("url") or ev.get("request_url") or ""),
        "parameter": str(ev.get("parameter") or ""),
        "confirmed": str(ev.get("confirmed", "")),
        "suggested_assignee": str(rem.get("suggested_assignee") or ""),
    }


def findings_to_csv(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return ""
    buf = io.StringIO()
    rows = [export_csv_row(f) for f in findings]
    w = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
    return buf.getvalue()


def export_siem_json(finding: dict[str, Any], *, scan_id: str | None = None, target: dict | None = None) -> dict:
    ev = finding.get("evidence") or {}
    conf = confidence_for_finding(finding, ev)
    obs = extract_observables(finding, scan_id=scan_id)
    rem = remediation_for_finding(finding, target_context=target)
    fix = (rem.get("fix_options") or [{}])[0]
    return {
        "source": "webaudit",
        "event_type": "finding",
        "scan_id": scan_id,
        "finding_id": finding.get("id"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "category": finding.get("category"),
        "confidence_level": conf.get("level"),
        "confidence_reason": conf.get("reason"),
        "why_not_100": conf.get("why_not_100"),
        "triage_status": finding.get("triage_status", "open"),
        "false_positive": finding.get("false_positive", False),
        "url": ev.get("url") or ev.get("request_url"),
        "mitre_attack": ev.get("mitre_attack"),
        "owasp_wstg": ev.get("owasp_wstg"),
        "observables": obs.get("observables", []),
        "target": target,
        "remediation_summary": rem.get("executive_summary_ru") or rem.get("caring_intro"),
        "remediation_priority": rem.get("priority_ru"),
        "remediation_fix_title": fix.get("title"),
        "suggested_assignee": rem.get("suggested_assignee"),
    }


def export_siem_batch(findings: list[dict[str, Any]], **kwargs: Any) -> str:
    return json.dumps([export_siem_json(f, **kwargs) for f in findings], ensure_ascii=False, indent=2)


def export_groups_jira(
    findings: list[dict[str, Any]],
    *,
    target_context: dict | None = None,
) -> str:
    """One Jira ticket body per duplicate group (shared fix)."""
    from app.knowledge.finding_duplicates import group_findings

    groups = group_findings(findings)
    if not groups:
        # Fall back to single findings
        return "\n\n----\n\n".join(
            export_jira_markdown(f, target_context=target_context) for f in findings[:20]
        )

    by_id = {str(f.get("id")): f for f in findings if f.get("id")}
    blocks: list[str] = []
    for g in groups:
        lead_id = (g.get("finding_ids") or [None])[0]
        lead = by_id.get(lead_id) or {"title": g.get("title_pattern"), "category": g.get("category"), "severity": (g.get("severities") or ["medium"])[0], "description": "", "evidence": {}}
        rem = remediation_for_finding(lead, target_context=target_context)
        urls = "\n".join(f"* {u}" for u in (g.get("urls") or [])[:15])
        blocks.append(
            f"h2. [{str(lead.get('severity', 'medium')).upper()}] "
            f"{g.get('title_pattern')} (×{g.get('count')} URLs)\n\n"
            f"*Category:* {g.get('category')}\n"
            f"*Suggested assignee:* {rem.get('suggested_assignee') or 'Разработка'}\n"
            f"*Shared fix:* {g.get('shared_fix_note')}\n\n"
            f"h3. Affected URLs\n\n{urls}\n\n"
            f"{remediation_markdown(lead, target_context=target_context)[:6000]}\n"
        )
    return "\n\n----\n\n".join(blocks)
