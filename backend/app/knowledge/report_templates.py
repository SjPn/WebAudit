"""Executive and technical report templates from scan findings."""

from __future__ import annotations

from typing import Any

from app.knowledge.finding_remediation import remediation_for_finding, remediation_markdown

_SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _sorted_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(
        findings,
        key=lambda f: (-_SEV_ORDER.get(str(f.get("severity", "info")).lower(), 0), f.get("title", "")),
    )


def executive_summary(
    findings: list[dict[str, Any]],
    *,
    target_url: str = "",
    client_name: str | None = None,
    coverage: dict[str, Any] | None = None,
) -> str:
    by_sev: dict[str, int] = {}
    for f in findings:
        s = str(f.get("severity", "info")).lower()
        by_sev[s] = by_sev.get(s, 0) + 1
    confirmed = sum(
        1
        for f in findings
        if f.get("triage_status") == "confirmed" or (f.get("evidence") or {}).get("confirmed")
    )
    fp = sum(1 for f in findings if f.get("triage_status") == "false_positive" or f.get("false_positive"))

    greeting = f"Уважаемая команда {client_name}," if client_name else "Уважаемая команда,"

    from app.knowledge.coverage_score import assurance_stamp

    stamp = (coverage or {}).get("assurance") or assurance_stamp(coverage)

    lines = [
        "# Executive Summary",
        "",
        greeting,
        "",
        "Мы провели авторизованную проверку безопасности. Цель отчёта — помочь вам "
        "**снизить риски до релиза**, а не перегрузить списоком «проблем ради проблем». "
        "Каждая находка сопровождается практическими шагами исправления и проверки.",
        "",
        f"**Объект проверки:** {target_url or 'N/A'}",
        f"**Всего сигналов:** {len(findings)}",
        f"**Подтверждено (triage/авто):** {confirmed}",
        f"**Отмечено как ложное срабатывание:** {fp}",
        "",
        "## Важно про покрытие",
        "",
        stamp.get("stamp_ru")
        or "Это DAST-прогон: отсутствие находок ≠ доказательство безопасности.",
        "",
        "## Распределение по критичности",
        "",
    ]
    for sev in ("critical", "high", "medium", "low", "info"):
        if by_sev.get(sev):
            lines.append(f"- **{sev.upper()}:** {by_sev[sev]}")
    lines.extend(["", "## На что обратить внимание в первую очередь", ""])
    top = [f for f in _sorted_findings(findings) if str(f.get("severity")).lower() in ("critical", "high", "medium")][:6]
    if top:
        for f in top:
            r = remediation_for_finding(f)
            lines.append(f"- **[{f.get('severity', '').upper()}]** {f.get('title')} — {r.get('priority_ru', '')}")
    else:
        gaps_n = len((coverage or {}).get("gaps") or [])
        score = int((coverage or {}).get("score") or 0)
        if gaps_n or score < 75:
            lines.append(
                "- Критичных находок в этом прогоне нет, но **покрытие неполное** "
                f"(score {score}/100, gaps {gaps_n}) — нельзя считать приложение «безопасным»."
            )
        else:
            lines.append(
                "- Критичных открытых находок в DAST-прогоне не выявлено. "
                "Это не замена threat-model / code review / retest после изменений."
            )
    lines.extend(
        [
            "",
            "## Наши рекомендации",
            "",
            "1. Исправить confirmed critical/high на staging.",
            "2. Повторный скан (retest) по тем же URL.",
            "3. Закрыть coverage gaps (2 роли, Browser, OOB) если score < 75.",
            "4. Пройти threat-model checklist (крипто / trust boundaries).",
            "5. Зафиксировать принятые риски (accepted risk) с сроком пересмотра.",
            "",
            "Мы готовы помочь с приоритизацией и уточнением шагов для вашей команды разработки.",
        ]
    )
    return "\n".join(lines)


def technical_appendix(findings: list[dict[str, Any]]) -> str:
    lines = ["# Technical Appendix", ""]
    for i, f in enumerate(_sorted_findings(findings), 1):
        ev = f.get("evidence") or {}
        lines.extend(
            [
                f"## {i}. {f.get('title')}",
                "",
                f"- **Severity:** {f.get('severity')}",
                f"- **Category:** {f.get('category')}",
                f"- **Triage:** {f.get('triage_status', 'open')}",
                f"- **URL:** {ev.get('url') or ev.get('request_url') or '—'}",
                "",
                f.get("description", ""),
                "",
            ]
        )
        for step in f.get("reproduction_steps") or []:
            lines.append(f"1. {step}")
        lines.append("")
        lines.append(remediation_markdown(f))
        lines.append("")
    return "\n".join(lines)


def client_care_intro() -> str:
    return (
        "Этот отчёт подготовлен в формате «партнёрской проверки»: мы показываем, что можно улучшить, "
        "и даём готовые варианты исправления. Ложные срабатывания отмечайте в triage — "
        "мы не считаем их «долгом» перед заказчиком."
    )


def client_delivery_pack(
    findings: list[dict[str, Any]],
    *,
    target_url: str = "",
    client_name: str | None = None,
    coverage: dict[str, Any] | None = None,
) -> str:
    """One-file pentest delivery pack: executive + top remediations + retest ask."""
    intro = client_care_intro()
    exec_md = executive_summary(
        findings, target_url=target_url, client_name=client_name, coverage=coverage
    )
    top = [
        f
        for f in _sorted_findings(findings)
        if str(f.get("severity")).lower() in ("critical", "high")
        and f.get("triage_status") != "false_positive"
    ][:8]
    lines = [
        "# Client delivery pack",
        "",
        intro,
        "",
        "---",
        "",
        exec_md,
        "",
        "## Готовые тикеты (critical/high)",
        "",
    ]
    if not top:
        lines.append("_Нет открытых critical/high — см. technical appendix._")
    for f in top:
        lines.append(remediation_markdown(f))
        lines.append("")
    lines.extend(
        [
            "## Следующий шаг",
            "",
            "1. Завести тикеты (Jira/GitLab export из UI).",
            "2. Исправить на staging.",
            "3. Запустить **Retest** в WEBAUDIT (compare → зелёный progress).",
            "",
        ]
    )
    return "\n".join(lines)
