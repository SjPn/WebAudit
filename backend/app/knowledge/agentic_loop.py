"""Agentic follow-up: finding → next probes → retest plan."""

from __future__ import annotations

from typing import Any


CATEGORY_FOLLOWUPS: dict[str, list[dict[str, str]]] = {
    "sqli": [
        {"action": "retest_param", "note_ru": "Повторить SQLi на тот же параметр с time-based"},
        {"action": "expand_params", "note_ru": "Проверить соседние параметры той же формы"},
    ],
    "xss": [
        {"action": "retest_param", "note_ru": "Подтвердить отражение в другом контексте"},
        {"action": "stored_check", "note_ru": "Проверить сохранение payload после reload"},
    ],
    "idor": [
        {"action": "bol_horizontal", "note_ru": "Перебрать соседние id (±1..10)"},
        {"action": "role_switch", "note_ru": "Повторить с другой auth_role"},
    ],
    "jwt": [
        {"action": "alg_none", "note_ru": "Проверить alg=none / kid path"},
        {"action": "role_claim", "note_ru": "Подменить claim role/admin"},
    ],
    "cms-cve": [
        {"action": "version_confirm", "note_ru": "Подтвердить версию плагина по readme"},
        {"action": "nuclei_cve", "note_ru": "Запустить nuclei по CVE id"},
    ],
    "auth-bypass": [
        {"action": "credential_rotate_check", "note_ru": "Убедиться что слабый пароль всё ещё работает"},
        {"action": "lockout", "note_ru": "Проверить lockout после N попыток"},
    ],
}


def plan_followups(findings: list[dict[str, Any]], *, max_items: int = 12) -> list[dict[str, Any]]:
    plans: list[dict[str, Any]] = []
    for f in findings:
        if f.get("false_positive") or f.get("triage_status") == "false_positive":
            continue
        cat = str(f.get("category") or "").lower()
        key = None
        for k in CATEGORY_FOLLOWUPS:
            if k in cat:
                key = k
                break
        steps = CATEGORY_FOLLOWUPS.get(key or "", [])
        if not steps:
            steps = [{"action": "manual_verify", "note_ru": "Ручная верификация + triage"}]
        plans.append(
            {
                "finding_id": f.get("id"),
                "title": f.get("title"),
                "category": f.get("category"),
                "severity": f.get("severity"),
                "url": f.get("url"),
                "steps": steps,
                "suggested_retest": True,
            }
        )
        if len(plans) >= max_items:
            break
    return plans


def build_agentic_retest_options(finding: dict[str, Any]) -> dict[str, Any]:
    """Options fragment to feed into a focused retest scan."""
    url = finding.get("url")
    cat = str(finding.get("category") or "").lower()
    threats = []
    if "sqli" in cat:
        threats = ["sqli"]
    elif "xss" in cat:
        threats = ["xss"]
    elif "idor" in cat or "auth" in cat:
        threats = ["idor", "auth"]
    elif "jwt" in cat:
        threats = ["jwt"]
    else:
        threats = ["xss", "sqli"]
    return {
        "preset": "assurance",
        "threats": threats,
        "retest_urls": [url] if url else [],
        "retest_finding_id": finding.get("id"),
        "enable_active": True,
        "confirmed_only_report": True,
    }
