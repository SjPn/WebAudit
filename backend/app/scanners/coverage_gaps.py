"""Coverage / skip diagnostics for AuthZ, browser, OOB — honest green reports."""

from __future__ import annotations

from app.scanners.types import ScanFinding


def coverage_missing_second_role(*, idor_threat: bool = False) -> ScanFinding:
    """Emit when cross-role IDOR/AuthZ cannot run."""
    return ScanFinding(
        title="AuthZ / cross-role IDOR skipped — нужна вторая роль",
        category="coverage",
        severity="info",
        description=(
            "Сканер не проверял object-level authorization (IDOR/BOLA) и AuthZ playbooks: "
            "в конфиге меньше двух ролей (auth_roles). Зелёный отчёт по IDOR не означает "
            "отсутствие дыр — проверка просто не запускалась."
        ),
        evidence={
            "gap": "multi_role_authz",
            "attack_type": "coverage_gap",
            "idor_threat_selected": idor_threat,
            "hint_ru": (
                "Advanced → Authenticated scan → Second role (cross-role IDOR). "
                "Два аккаунта с разными правами или объектами."
            ),
            "diagnostic": True,
        },
        reproduction_steps=[
            "Добавьте auth_roles с ≥2 ролями (логин/пароль или bearer)",
            "Перезапустите скан — фазы idor + authz_playbooks выполнятся автоматически",
        ],
        confirmed=False,
        diagnostic=True,
    )


def coverage_browser_disabled() -> ScanFinding:
    return ScanFinding(
        title="Browser / DOM XSS skipped — модуль browser выключен",
        category="coverage",
        severity="info",
        description=(
            "DOM XSS и клиентские sinks не проверялись (Playwright). "
            "Включите модуль browser или preset Full / Red."
        ),
        evidence={
            "gap": "browser_dom_xss",
            "attack_type": "coverage_gap",
            "diagnostic": True,
        },
        confirmed=False,
        diagnostic=True,
    )


def coverage_roles_ready(role_count: int) -> ScanFinding:
    return ScanFinding(
        title=f"Multi-role AuthZ enabled ({role_count} roles)",
        category="coverage",
        severity="info",
        description=(
            f"Обнаружено {role_count} ролей — будут запущены cross-role IDOR и AuthZ playbooks."
        ),
        evidence={
            "gap": "multi_role_ready",
            "attack_type": "coverage_info",
            "role_count": role_count,
            "diagnostic": True,
        },
        confirmed=True,
        diagnostic=True,
    )
