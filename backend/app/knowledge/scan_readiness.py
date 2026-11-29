"""Pre-scan readiness / client-assurance gate.

Predicts coverage and lists blockers so operators do not ship a green report
that only means «we did not look hard enough».
"""

from __future__ import annotations

from typing import Any

from app.knowledge.coverage_score import (
    ASSURANCE_MIN_SCORE,
    assurance_stamp,
    build_coverage_report,
)

# Manual layers DAST cannot prove — always listed for client honesty.
MANUAL_REMAINING: list[dict[str, str]] = [
    {
        "id": "threat_model",
        "title_ru": "Threat model / trust boundaries",
        "hint_ru": "Чеклист GET /scans/threat-model + разбор архитектуры (не runtime-пробы).",
    },
    {
        "id": "crypto_private_repo",
        "title_ru": "Полный SAST по приватному репо",
        "hint_ru": (
            "WEBAUDIT уже сканирует JS/source maps/.env если они доступны (crypto SAST-lite). "
            "Закрытый код без утечки артефактов — Semgrep/CodeQL в CI."
        ),
    },
    {
        "id": "business_process",
        "title_ru": "Сложные бизнес-сценарии",
        "hint_ru": "Race/coupon/transfer эвристики есть; полный процесс — руками или с 2 ролями + сценарий.",
    },
]


def _draft_config_from_modules(
    *,
    modules: dict[str, Any] | None = None,
    threat_types: list[str] | None = None,
    auth_roles: list[Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    m = modules or {}
    threats = list(threat_types or [])
    cfg: dict[str, Any] = {
        "enable_browser": bool(m.get("browser") or m.get("enable_browser")),
        "enable_oob": bool(m.get("oob") if "oob" in m else (extra or {}).get("enable_oob", True)),
        "enable_nuclei": bool(m.get("infra") or m.get("nuclei") or (extra or {}).get("enable_nuclei")),
        "enable_credential_brute": bool(m.get("credential_brute")),
        "enable_active": bool(m.get("active", True)),
        "safe_mode": bool(m.get("safe_mode", True)),
        "threat_types": threats,
        "logic_threats": [t for t in threats if t in ("idor", "auth_bypass", "business_logic")],
        "auth_roles": auth_roles or [],
        **(extra or {}),
    }
    if "enable_oob" in (extra or {}):
        cfg["enable_oob"] = bool(extra["enable_oob"])
    return cfg


def evaluate_readiness(
    config: dict[str, Any] | None = None,
    *,
    modules: dict[str, Any] | None = None,
    threat_types: list[str] | None = None,
    auth_roles: list[Any] | None = None,
    assurance_mode: bool = False,
    oob_reachable: bool | None = None,
) -> dict[str, Any]:
    """Return predicted coverage + blockers + whether client may treat scan as 'deep enough'."""
    if config:
        cfg = dict(config)
        if threat_types is not None:
            cfg["threat_types"] = threat_types
        if auth_roles is not None:
            cfg["auth_roles"] = auth_roles
    else:
        cfg = _draft_config_from_modules(
            modules=modules,
            threat_types=threat_types,
            auth_roles=auth_roles,
            extra={"assurance_mode": assurance_mode} if assurance_mode else None,
        )

    if assurance_mode:
        cfg["assurance_mode"] = True

    coverage = build_coverage_report(cfg)
    threats = [str(t).lower() for t in (cfg.get("threat_types") or [])]
    logic = [str(t).lower() for t in (cfg.get("logic_threats") or [])]
    roles = cfg.get("auth_roles") or []
    roles_n = len(roles) if isinstance(roles, list) else 0

    blockers: list[dict[str, str]] = []
    recommendations: list[dict[str, str]] = []

    idor_wanted = "idor" in threats or "idor" in logic
    if idor_wanted and roles_n < 2:
        blockers.append(
            {
                "id": "need_second_role",
                "severity": "high",
                "title_ru": "Нужна вторая роль для IDOR/AuthZ",
                "hint_ru": "Advanced → Second role (два аккаунта). Иначе AuthZ почти не проверяется.",
            }
        )

    if ("xss" in threats) and not cfg.get("enable_browser"):
        item = {
            "id": "need_browser",
            "severity": "high",
            "title_ru": "XSS выбран, Browser выключен",
            "hint_ru": "Включите модуль Browser — иначе DOM XSS почти не покрыт.",
        }
        (blockers if assurance_mode else recommendations).append(item)

    if not cfg.get("enable_oob", True):
        recommendations.append(
            {
                "id": "enable_oob",
                "severity": "medium",
                "title_ru": "OOB выключен",
                "hint_ru": "Blind SSRF/XXE/XSS через callback слабее без OOB.",
            }
        )
    elif oob_reachable is False:
        recommendations.append(
            {
                "id": "oob_unreachable",
                "severity": "medium",
                "title_ru": "OOB-серверы недоступны",
                "hint_ru": "Interactsh register не ответил — blind-пробы будут inconclusive.",
            }
        )

    if cfg.get("safe_mode", True) and assurance_mode:
        recommendations.append(
            {
                "id": "safe_mode",
                "severity": "low",
                "title_ru": "safe_mode ограничивает глубину",
                "hint_ru": "Для максимальной глубины на staging снимите safe_mode (осознанно).",
            }
        )

    if not cfg.get("enable_credential_brute") and not cfg.get("enable_active"):
        recommendations.append(
            {
                "id": "login_hardening",
                "severity": "medium",
                "title_ru": "Login hardening / active выключены",
                "hint_ru": "Включите active (login spray/lockout/SQLi) или credential_brute.",
            }
        )

    score = int(coverage.get("score") or 0)
    browser_on = bool(cfg.get("enable_browser"))
    # Depth readiness ≠ score 100: enough that AuthZ/DOM/login actually run.
    deep_ok = not blockers and browser_on and roles_n >= (2 if (assurance_mode or idor_wanted) else 0)
    if assurance_mode:
        deep_ok = deep_ok and roles_n >= 2 and bool(cfg.get("enable_active") or cfg.get("enable_credential_brute"))

    verdict = (
        "ready_for_deep_audit"
        if deep_ok
        else ("blocked" if blockers else "partial_coverage")
    )

    client_message_ru = (
        "Конфиг достаточен для глубокого DAST-прогона. Пустой отчёт всё равно ≠ доказательство "
        "отсутствия уязвимостей: остаётся threat-model / крипто / сложная бизнес-логика."
        if deep_ok
        else (
            "Нельзя выдавать клиенту «всё чисто» по этому конфигу: закройте blockers "
            "(роли / browser) или используйте preset «Client assurance»."
            if blockers
            else "Частичное покрытие — зелёный отчёт будет означать «не нашли в узком прогоне»."
        )
    )

    return {
        "verdict": verdict,
        "client_sleep_ok": False,  # never claim sleep_ok from readiness alone
        "deep_audit_ready": deep_ok,
        "score_meets_assurance_bar": score >= ASSURANCE_MIN_SCORE,
        "assurance_mode": bool(cfg.get("assurance_mode") or assurance_mode),
        "min_score": ASSURANCE_MIN_SCORE,
        "predicted_coverage": coverage,
        "blockers": blockers,
        "recommendations": recommendations,
        "manual_remaining": MANUAL_REMAINING,
        "client_message_ru": client_message_ru,
        "fix_actions": _fix_actions(blockers, recommendations, threats),
    }


def _fix_actions(
    blockers: list[dict[str, str]],
    recommendations: list[dict[str, str]],
    threats: list[str],
) -> list[dict[str, Any]]:
    actions: list[dict[str, Any]] = []
    ids = {b["id"] for b in blockers} | {r["id"] for r in recommendations}
    if "need_second_role" in ids:
        actions.append({"id": "enable_second_role", "modules": {}, "ui": "second_role"})
    if "need_browser" in ids or "xss" in threats:
        actions.append({"id": "enable_browser", "modules": {"browser": True}})
    if "enable_oob" in ids:
        actions.append({"id": "enable_oob", "config": {"enable_oob": True}})
    return actions

