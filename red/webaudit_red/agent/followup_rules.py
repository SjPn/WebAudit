"""Rule-based follow-up planner from WEBAUDIT findings (Phase A)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


@dataclass
class FollowUpAction:
    tool: str  # nuclei_scan | ffuf_dirs | nmap_scan | note | webaudit_rescan
    reason: str
    params: dict[str, str] = field(default_factory=dict)


def _text_blob(f: dict[str, Any]) -> str:
    parts = [
        f.get("title") or "",
        f.get("category") or "",
        f.get("description") or "",
        str(f.get("evidence") or ""),
    ]
    return " ".join(parts).lower()


def plan_followups(
    findings: list[dict[str, Any]],
    events: list[dict[str, Any]],
    target_url: str,
    *,
    max_actions: int = 5,
) -> list[FollowUpAction]:
    actions: list[FollowUpAction] = []
    seen_tools: set[str] = set()

    def add(tool: str, reason: str, **params: str) -> None:
        key = f"{tool}:{params}"
        if tool in seen_tools and tool != "note":
            return
        if len([a for a in actions if a.tool != "note"]) >= max_actions and tool != "note":
            return
        seen_tools.add(tool)
        actions.append(FollowUpAction(tool=tool, reason=reason, params=dict(params)))

    critical_high = [f for f in findings if (f.get("severity") or "").lower() in ("critical", "high")]

    for f in findings:
        blob = _text_blob(f)
        sev = (f.get("severity") or "").lower()

        if any(k in blob for k in ("sqli", "sql injection", "sql_injection")):
            add(
                "note",
                f"SQLi signal ({sev}): review fuzz evidence and DB error patterns in WEBAUDIT findings.",
            )
            if "nuclei_scan" not in seen_tools:
                add("nuclei_scan", "SQLi-related finding — run nuclei CVE/sqli templates", url=target_url)

        if any(k in blob for k in ("xss", "cross-site scripting", "dom xss")):
            add("note", f"XSS signal ({sev}): check browser phase and reflected payloads.")

        if any(k in blob for k in ("ssrf", "server-side request")):
            add("note", f"SSRF signal ({sev}): verify OOB phase if enabled; review internal URL probes.")
            add("nuclei_scan", "SSRF finding — nuclei misconfig/exposure templates", url=target_url)

        if any(k in blob for k in ("idor", "bola", "broken access", "access control")):
            add(
                "note",
                "IDOR/BOLA: re-run with auth_roles (two accounts) in Advanced for cross-role checks.",
            )

        if any(k in blob for k in ("auth bypass", "auth_bypass", "vertical", "privilege", "admin")):
            add("note", "Auth bypass hint: enable auth_enabled + test admin paths with session context.")
            add("ffuf_dirs", "Auth/admin finding — directory discovery for privileged paths", url=target_url)

        if "403" in blob or "401" in blob:
            add("note", "Access denied responses — may need authenticated scan or role comparison.")

        if any(k in blob for k in ("secret", "api key", "token", "credential")):
            add("note", f"Secret exposure ({sev}): rotate credentials; restrict file exposure.")

    event_text = " ".join(
        (e.get("message") or "") + str(e.get("detail") or "") for e in events[-30:]
    ).lower()
    if "waf" in event_text or "cloudflare" in event_text:
        add("note", "WAF detected — consider waf_safe preset or confirmed_only on re-scan.")

    if not critical_high and len(findings) < 3:
        host = urlparse(target_url).hostname or target_url
        add("nmap_scan", "Few findings — light recon on host", target=host)
        add("ffuf_dirs", "Few findings — directory fuzz", url=target_url)

    if critical_high and "nuclei_scan" not in seen_tools:
        add(
            "nuclei_scan",
            f"{len(critical_high)} critical/high — nuclei template pass",
            url=target_url,
        )

    return actions[: max_actions + 3]


def WebauditClient_host(url: str) -> str:
    return urlparse(url).hostname or url
