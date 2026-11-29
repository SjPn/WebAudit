"""SOC triage playbooks — log queries and containment, not exploitation."""

from __future__ import annotations

from typing import Any

# category -> list of {title, action, siem_hint, expect}
_SOC: dict[str, list[dict[str, str]]] = {
    "sqli": [
        {
            "title": "WAF / app logs: SQL errors",
            "action": "Поиск syntax error, mysql, ORA-, PostgreSQL в access/error logs за 24–72 ч.",
            "siem_hint": 'index=web (sql syntax OR mysql OR postgresql OR "ORA-") src_ip=*',
            "expect": "Повторяющиеся 500 + SQL-ошибка с одного IP/параметра — эскалация.",
        },
        {
            "title": "DB audit logs",
            "action": "Проверить необычные SELECT/UNION/sleep от app-учётки.",
            "siem_hint": "index=db user=app_* (UNION OR SLEEP OR WAITFOR)",
            "expect": "Аномальные запросы совпадают по времени с алертом.",
        },
    ],
    "xss": [
        {
            "title": "Reflected payload в access log",
            "action": "Искать <script, onerror=, javascript: в query/body.",
            "siem_hint": 'index=web uri="*<script*" OR uri="*onerror*"',
            "expect": "Одиночный probe vs массовый скан — разная приоритизация.",
        },
        {
            "title": "CSP violations",
            "action": "Проверить report-uri / CSP reports если включены.",
            "siem_hint": "index=csp blocked-uri=*",
            "expect": "Нарушения CSP подтверждают попытку XSS.",
        },
    ],
    "weak-credentials": [
        {
            "title": "Brute force / spray",
            "action": "Серия 401/403 с одного IP; spike failed logins.",
            "siem_hint": "index=auth status=failed | stats count by src_ip | where count>20",
            "expect": "Корреляция с успешным login после серии failures.",
        },
    ],
    "env-exposure": [
        {
            "title": "Доступ к .env / backup",
            "action": "GET 200 на /.env, .git, backup в access logs.",
            "siem_hint": 'index=web uri="*/.env" status=200',
            "expect": "Внешний IP получил 200 — срочная ротация секретов.",
        },
    ],
    "cors": [
        {
            "title": "Origin reflection",
            "action": "Искать Access-Control-Allow-Origin с чужим Origin в API logs.",
            "siem_hint": 'index=api "Access-Control-Allow-Origin" NOT "same-origin"',
            "expect": "Запросы с evil Origin + credentials.",
        },
    ],
    "ssrf": [
        {
            "title": "Internal fetch",
            "action": "Исходящие запросы app-сервера на 127.0.0.1, 169.254.169.254.",
            "siem_hint": "index=proxy dest_ip=169.254.169.254 OR dest_ip=127.0.0.1",
            "expect": "Совпадение с параметром url/fetch в access log.",
        },
    ],
}

_DEFAULT = [
    {
        "title": "Корреляция access + error logs",
        "action": "Сопоставить URL/параметр из алерта с логами за ±1 ч.",
        "siem_hint": "index=web url=<FROM_ALERT> earliest=-1h",
        "expect": "Повторяемость и источник (сканер vs единичный IP).",
    },
    {
        "title": "Оценка impact",
        "action": "Prod vs staging, ПДн, payment — повысить/понизить приоритет очереди.",
        "siem_hint": "",
        "expect": "Тикет с правильным SLA.",
    },
]

_D3FEND: dict[str, str] = {
    "sqli": "D3FEND D3-PA — Parameterized queries; мониторинг SQL errors (D3-ANAA).",
    "xss": "D3FEND D3-EHP — Output encoding; CSP (D3-PHC).",
    "ssrf": "D3FEND D3-ITF — Ingress traffic filtering; блок metadata IP.",
    "weak-credentials": "D3FEND D3-SPP — Strong password policy; MFA (D3-MFA).",
    "env-exposure": "D3FEND D3-CH — Configuration hardening; секреты в vault.",
    "cors": "D3FEND D3-ACH — Application configuration hardening.",
    "idor": "D3FEND D3-UBA — Object-level authorization на сервере.",
    "jwt": "D3FEND D3-OTP — Token validation; короткий TTL.",
}


def soc_playbook_for_finding(finding: dict[str, Any]) -> dict[str, Any]:
    cat = str(finding.get("category") or "").lower()
    steps = list(_SOC.get(cat, _SOC.get(cat.replace("_", "-"), [])) or _DEFAULT)
    waf_note = None
    ev = finding.get("evidence") or {}
    if ev.get("waf_correlation"):
        waf_note = ev["waf_correlation"].get("message")
    return {
        "steps": steps[:6],
        "d3fend": _D3FEND.get(cat, "D3FEND D3-AN — Application monitoring."),
        "waf_note": waf_note,
        "escalate_if": "confirmed + prod + ПДн/payment в business_context",
    }
