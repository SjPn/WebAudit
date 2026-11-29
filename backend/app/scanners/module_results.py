"""Structured module execution summaries for Live scan events."""

from __future__ import annotations

from collections import Counter
from typing import Any

from app.scanners.types import ScanFinding


def _finding_confirmed(sf: Any) -> bool:
    if hasattr(sf, "confirmed"):
        return bool(getattr(sf, "confirmed"))
    ev = getattr(sf, "evidence", None) or {}
    if isinstance(ev, dict) and "confirmed" in ev:
        return bool(ev["confirmed"])
    return True


def _severity_counts(findings: list[Any]) -> dict[str, int]:
    c: Counter[str] = Counter()
    for sf in findings:
        c[str(sf.severity or "info").lower()] += 1
    return dict(c)


def _category_counts(findings: list[Any]) -> dict[str, int]:
    c: Counter[str] = Counter()
    for sf in findings:
        c[str(sf.category or "unknown")] += 1
    return dict(c)


def findings_summary(
    module: str,
    findings: list[Any],
    *,
    note_ru: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    """Generic completion payload for modules that primarily emit findings."""
    confirmed = sum(1 for sf in findings if _finding_confirmed(sf))
    return {
        "kind": module,
        "findings_count": len(findings),
        "confirmed_count": confirmed,
        "by_severity": _severity_counts(findings),
        "by_category": _category_counts(findings),
        "sample_titles": [sf.title for sf in findings[:12]],
        "note_ru": note_ru,
        **extra,
    }


def _finding_evidence(findings: list[ScanFinding], attack_type: str) -> dict[str, Any]:
    for sf in findings:
        ev = sf.evidence or {}
        if ev.get("attack_type") == attack_type:
            return ev
    return {}


def recon_result(
    findings: list[ScanFinding],
    extra_urls: list[str],
    *,
    base_url: str,
    domain: str,
) -> dict[str, Any]:
    sub_ev = _finding_evidence(findings, "subdomain_enum")
    tech_ev = _finding_evidence(findings, "tech_fingerprint")
    hosts = list(sub_ev.get("hosts") or [])
    tech = list(tech_ev.get("signals") or [])
    return {
        "kind": "recon",
        "domain": domain,
        "base_url": base_url,
        "subdomains_count": len(hosts),
        "subdomains": hosts[:40],
        "discovered_hosts": list(extra_urls)[:20],
        "technology": tech,
        "findings_count": len(findings),
    }


def waf_result(findings: list[ScanFinding]) -> dict[str, Any]:
    detected: list[str] = []
    for sf in findings:
        if "WAF" in sf.title or "CDN" in sf.title:
            detected.append(sf.title)
    return {
        "kind": "waf_detect",
        "waf_detected": len(detected) > 0,
        "detections": detected[:10],
        "findings_count": len(findings),
        "note_ru": (
            "При обнаружении WAF/CDN часть payload в fuzz может давать ложные срабатывания."
            if detected
            else "Явных сигнатур WAF в baseline/probe не найдено."
        ),
    }


def crawl_result(
    *,
    pages_visited: int,
    endpoints_count: int,
    forms_count: int,
    parameters_count: int,
    sample_urls: list[str],
    graphql_paths_probed: int = 0,
    graphql_paths_confirmed: int = 0,
    graphql_confirmed_urls: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "kind": "crawl",
        "pages_visited": pages_visited,
        "endpoints_discovered": endpoints_count,
        "forms_found": forms_count,
        "parameters_found": parameters_count,
        "sample_urls": sample_urls[:20],
        "graphql_paths_probed": graphql_paths_probed,
        "graphql_paths_confirmed": graphql_paths_confirmed,
        "graphql_confirmed_urls": (graphql_confirmed_urls or [])[:10],
        "note_ru": (
            f"Прощупано типовых GraphQL-путей: {graphql_paths_probed}, "
            f"подтверждено: {graphql_paths_confirmed}. "
            "В списке URL — только реально обойденные страницы и подтверждённый GraphQL."
        ),
    }


def dir_discovery_result(
    findings: list[ScanFinding], *, paths_probed: int | None = None
) -> dict[str, Any]:
    hits: list[dict[str, Any]] = []
    sensitive: list[str] = []
    for sf in findings:
        ev = sf.evidence or {}
        if ev.get("attack_type") != "directory_discovery":
            continue
        if sf.severity in ("high", "critical") and ev.get("url"):
            sensitive.append(str(ev["url"]))
            continue
        for h in ev.get("hits") or []:
            if isinstance(h, dict):
                hits.append(h)
        if not (ev.get("hits")) and ev.get("url"):
            hits.append(
                {
                    "path": ev.get("url", ""),
                    "status": ev.get("status"),
                    "url": ev.get("url"),
                }
            )
    return {
        "kind": "dir_discovery",
        "paths_probed": paths_probed if paths_probed is not None else len(hits) or len(findings),
        "interesting_paths": hits[:30],
        "sensitive_paths": sensitive[:15],
        "findings_count": len(findings),
    }


def security_result(
    findings: list[ScanFinding],
    *,
    header_checks: int = 0,
    header_issues: int = 0,
) -> dict[str, Any]:
    base = findings_summary(
        "security",
        findings,
        note_ru="Проверены заголовки, cookies, CORS, CSRF и политики API.",
    )
    base["header_checks"] = header_checks
    base["header_issues"] = header_issues
    return base


def secrets_result(
    findings: list[ScanFinding],
    *,
    paths_probed: int,
) -> dict[str, Any]:
    paths_hit = [
        (sf.evidence or {}).get("path") or sf.title
        for sf in findings
        if (sf.evidence or {}).get("path") or "path" in sf.title.lower()
    ][:20]
    base = findings_summary(
        "secrets",
        findings,
        note_ru="Проверены типовые утечки (.env, .git, backup) и паттерны секретов в теле страницы.",
    )
    base["paths_probed"] = paths_probed
    base["paths_hit"] = paths_hit
    return base


def credential_brute_result(
    findings: list[ScanFinding],
    *,
    wordlist_label: str,
    forms_tested: int = 0,
) -> dict[str, Any]:
    attempts_max = 0
    login_success: dict[str, str] | None = None
    for sf in findings:
        ev = sf.evidence or {}
        att = ev.get("attempts") or []
        if isinstance(att, list):
            attempts_max = max(attempts_max, len(att))
        if ev.get("username") and ev.get("password"):
            login_success = {
                "username": str(ev["username"]),
                "password": str(ev["password"]),
                "url": str(ev.get("url") or ""),
            }
    base = findings_summary(
        "credential_brute",
        findings,
        note_ru="Перебор учётных данных по формам входа завершён.",
    )
    base["wordlist"] = wordlist_label
    base["forms_tested"] = forms_tested
    base["login_attempts_logged"] = attempts_max
    base["login_success"] = login_success
    return base


def fuzz_result(
    *,
    endpoints_tested: int,
    anomalies_found: int,
    threat_types: list[str],
    safe_mode: bool,
    by_category: dict[str, int] | None = None,
) -> dict[str, Any]:
    return {
        "kind": "fuzz",
        "endpoints_tested": endpoints_tested,
        "anomalies_found": anomalies_found,
        "threat_types": threat_types,
        "safe_mode": safe_mode,
        "by_category": by_category or {},
        "note_ru": (
            "Каждый параметр проверен выбранными типами injection; аномалии сравниваются с baseline."
        ),
    }


def browser_result(
    *,
    pages_captured: int,
    dom_findings_count: int,
    screenshots: int = 0,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "kind": "browser",
        "pages_captured": pages_captured,
        "dom_findings_count": dom_findings_count,
        "screenshots": screenshots,
        "error": error,
        "note_ru": "Playwright: DOM XSS и клиентская логика.",
    }


def infra_result(
    *,
    nmap_exit: int | None,
    msf_exit: int | None,
    nmap_ok: bool,
    msf_ok: bool,
    playbooks_domains: int,
) -> dict[str, Any]:
    return {
        "kind": "infra",
        "tools": [
            {"tool": "nmap", "exit_code": nmap_exit, "ok": nmap_ok},
            {"tool": "metasploit", "exit_code": msf_exit, "ok": msf_ok},
        ],
        "playbooks_domains": playbooks_domains,
        "note_ru": "Nmap/Metasploit в Kali sandbox; AD/cloud/mobile — ручные playbooks.",
    }


def oob_result(
    findings: list[ScanFinding],
    *,
    callbacks_seen: int = 0,
    diagnostics_count: int = 0,
) -> dict[str, Any]:
    base = findings_summary(
        "oob",
        findings,
        note_ru="Blind SSRF/XSS через out-of-band (Interactsh); callback = подтверждение.",
    )
    base["callbacks_seen"] = callbacks_seen
    base["diagnostics_count"] = diagnostics_count
    base["oob_available"] = diagnostics_count == 0
    return base


def nuclei_result(findings: list[ScanFinding], *, templates_note: str = "") -> dict[str, Any]:
    return findings_summary(
        "nuclei",
        findings,
        note_ru=templates_note or "Скан шаблонами Nuclei по целевому URL.",
    )


def idor_result(findings: list[ScanFinding], *, endpoints_checked: int = 0) -> dict[str, Any]:
    base = findings_summary(
        "idor",
        findings,
        note_ru="Cross-role BOLA: один и тот же объект под разными ролями/сессиями.",
    )
    base["endpoints_checked"] = endpoints_checked
    return base


def verify_result(findings: list[ScanFinding], *, retested: int = 0) -> dict[str, Any]:
    return findings_summary(
        "fuzz_verify",
        findings,
        note_ru="Повторная проверка high/critical fuzz-находок для снижения false positive.",
        retested_count=retested,
    )
