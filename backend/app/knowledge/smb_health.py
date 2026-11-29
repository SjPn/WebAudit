"""SMB Site Health — business-facing posture score (additive to DAST coverage)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.knowledge.coverage_score import ASSURANCE_MIN_SCORE, build_coverage_report
from app.knowledge.owner_remediation import top_owner_actions

_SEV = {"critical": 40, "high": 20, "medium": 8, "low": 2, "info": 0}


def _is_open(f: dict[str, Any]) -> bool:
    if f.get("false_positive"):
        return False
    return f.get("triage_status") not in ("false_positive",)


def _is_confirmed(f: dict[str, Any]) -> bool:
    ev = f.get("evidence") or {}
    return bool(f.get("confirmed") or ev.get("confirmed") or f.get("triage_status") == "confirmed")


def build_smb_health(
    findings: list[dict[str, Any]],
    *,
    config: dict[str, Any] | None = None,
    phases: dict[str, Any] | None = None,
    confirmed_only_report: bool = True,
) -> dict[str, Any]:
    """Return SMB health meter, top actions, and conditional «protected enough»."""
    cfg = config or {}
    coverage = cfg.get("coverage") if isinstance(cfg.get("coverage"), dict) else None
    if not coverage or "score" not in (coverage or {}):
        coverage = build_coverage_report(cfg, phases=phases, findings_hint=findings)

    open_all = [f for f in findings if _is_open(f)]
    confirmed = [f for f in open_all if _is_confirmed(f)]
    report_set = confirmed if confirmed_only_report else open_all

    by_sev: dict[str, int] = {}
    for f in report_set:
        s = str(f.get("severity", "info")).lower()
        by_sev[s] = by_sev.get(s, 0) + 1

    penalty = sum(_SEV.get(str(f.get("severity", "info")).lower(), 0) for f in report_set)
    # Soften unconfirmed noise when confirmed_only
    if confirmed_only_report:
        unconf_high = sum(
            1
            for f in open_all
            if not _is_confirmed(f) and str(f.get("severity")).lower() in ("critical", "high")
        )
        penalty += min(15, unconf_high * 3)

    cov_score = int(coverage.get("score") or 0)
    # Blend: start 100, subtract finding penalty, blend coverage honesty
    raw = max(0, 100 - penalty)
    health = int(round(0.7 * raw + 0.3 * cov_score))
    health = max(0, min(100, health))

    malware_hits = [
        f
        for f in open_all
        if str(f.get("category", "")).lower() in ("malware", "blacklist")
        or "malware" in str((f.get("evidence") or {}).get("attack_type", "")).lower()
        or "blacklist" in str((f.get("evidence") or {}).get("attack_type", "")).lower()
    ]
    cms_vuln = [
        f
        for f in open_all
        if str(f.get("category", "")).lower() in ("cms", "cms-cve")
        and str(f.get("severity", "")).lower() in ("critical", "high", "medium")
    ]

    crit = by_sev.get("critical", 0)
    high = by_sev.get("high", 0)
    gaps = coverage.get("gaps") or []

    deep_ok = bool((coverage.get("assurance") or {}).get("deep_audit_ready")) or (
        cov_score >= ASSURANCE_MIN_SCORE and len(gaps) <= 2
    )

    protected_enough = (
        health >= 80
        and crit == 0
        and high == 0
        and not malware_hits
        and deep_ok
    )

    if health >= 80:
        risk_ru = "низкий"
        risk_level = "low"
    elif health >= 55:
        risk_ru = "средний"
        risk_level = "medium"
    else:
        risk_ru = "высокий"
        risk_level = "high"

    actions = top_owner_actions(report_set if report_set else open_all, limit=5)

    # Proof-first: attach short evidence excerpts for report findings
    proofs: list[dict[str, Any]] = []
    for f in report_set[:15]:
        ev = f.get("evidence") or {}
        proofs.append(
            {
                "title": f.get("title"),
                "severity": f.get("severity"),
                "category": f.get("category"),
                "url": f.get("url") or ev.get("url"),
                "confirmed": _is_confirmed(f),
                "proof_excerpt": str(
                    ev.get("proof_of_exploit")
                    or ev.get("proof_excerpt")
                    or ev.get("proof")
                    or ev.get("response_excerpt")
                    or ev.get("body_excerpt")
                    or ev.get("payload")
                    or ev.get("pattern")
                    or f.get("description")
                    or ev.get("attack_type")
                    or ""
                )[:400],
                "proof_style": ev.get("proof_style")
                or ("verified_signal" if _is_confirmed(f) else None),
                "reproduction_steps": (f.get("reproduction_steps") or [])[:5]
                or ([f"Откройте {f.get('url') or ev.get('url') or 'URL из finding'}"] if (f.get("url") or ev.get("url")) else []),
            }
        )

    verdict_ru = (
        "По доступным проверкам сайт выглядит достаточно защищённым для малого бизнеса. "
        "Это не страховка от zero-day — включите еженедельный мониторинг."
        if protected_enough
        else (
            "Есть подтверждённые риски или неполное покрытие — сначала закройте шаги ниже, затем Retest."
            if crit or high or malware_hits
            else "Критичных подтверждённых дыр мало, но покрытие/мониторинг ещё не дают полной уверенности."
        )
    )

    return {
        "health_score": health,
        "risk_level": risk_level,
        "risk_ru": risk_ru,
        "protected_enough": protected_enough,
        "verdict_ru": verdict_ru,
        "disclaimer_ru": (
            "Срез WEBAUDIT (DAST + доступные артефакты). Не замена пентесту по ТЗ и не гарантия "
            "отсутствия уязвимостей. Уверенность растёт после Retest и мониторинга."
        ),
        "counts": {
            "findings_open": len(open_all),
            "findings_confirmed": len(confirmed),
            "findings_in_report": len(report_set),
            "by_severity": by_sev,
            "malware_or_blacklist": len(malware_hits),
            "cms_issues": len(cms_vuln),
        },
        "coverage": {
            "score": cov_score,
            "gaps_count": len(gaps),
            "summary": coverage.get("summary"),
            "deep_audit_ready": deep_ok,
        },
        "top_actions": actions[:3],
        "owner_actions": actions,
        "proofs": proofs,
        "proof_first": True,
        "confirmed_only": confirmed_only_report,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seal": {
            "eligible": protected_enough,
            "label_ru": "WEBAUDIT · проверено" if protected_enough else None,
            "note_ru": (
                "Бейдж можно показать на сайте только пока protected_enough=true и дата свежая (<14 дней)."
                if protected_enough
                else "Бейдж недоступен: закройте critical/high, malware и доберите coverage."
            ),
        },
    }


def smb_report_markdown(health: dict[str, Any], *, target_url: str = "") -> str:
    lines = [
        "# Отчёт для владельца бизнеса (SMB)",
        "",
        f"**Сайт:** {target_url or 'N/A'}",
        f"**Health score:** {health.get('health_score')}/100 — риск {health.get('risk_ru')}",
        f"**Условно защищён:** {'да' if health.get('protected_enough') else 'нет'}",
        "",
        health.get("verdict_ru") or "",
        "",
        f"_{health.get('disclaimer_ru')}_",
        "",
        "## Сделайте сейчас (топ-3)",
        "",
    ]
    for i, a in enumerate(health.get("top_actions") or [], 1):
        lines.append(f"### {i}. {a.get('title_ru')}")
        lines.append("")
        lines.append(a.get("why_ru") or "")
        lines.append("")
        for step in a.get("steps_ru") or []:
            lines.append(f"- {step}")
        lines.append("")
    lines.extend(
        [
            "## Цифры",
            "",
            f"- Подтверждённых в отчёте: {health.get('counts', {}).get('findings_in_report')}",
            f"- Coverage: {health.get('coverage', {}).get('score')}/100",
            f"- Malware/blacklist сигналов: {health.get('counts', {}).get('malware_or_blacklist')}",
            "",
            "## Доказательства (proof-first)",
            "",
        ]
    )
    for p in health.get("proofs") or []:
        lines.append(f"### {p.get('title')}")
        lines.append(f"- Severity: {p.get('severity')} | confirmed={p.get('confirmed')}")
        if p.get("url"):
            lines.append(f"- URL: {p.get('url')}")
        if p.get("proof_excerpt"):
            lines.append(f"- Excerpt: `{p.get('proof_excerpt')[:200]}`")
        for step in p.get("reproduction_steps") or []:
            lines.append(f"- {step}")
        lines.append("")
    return "\n".join(lines)
