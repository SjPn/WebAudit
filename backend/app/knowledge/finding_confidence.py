"""Operator-facing confidence level for findings."""

from __future__ import annotations

from typing import Any

_WEAK_ONLY = frozenset({"timing_anomaly"})
_MEDIUM_ONLY = frozenset({"length_anomaly", "status_code"})


def _why_not_100(level: str, reason: str, ev: dict[str, Any], finding: dict[str, Any]) -> str | None:
    if level == "confirmed":
        return None
    hints: list[str] = [reason]
    if level == "unconfirmed":
        hints.append(
            "Для 100% уверенности: воспроизведите шаги из manual follow-up на staging "
            "и отметьте triage «confirmed» или «false_positive»."
        )
        if not ev.get("proof") and not ev.get("confirmed"):
            hints.append("Сейчас нет proof/confirmed — это сигнал сканера, не финальный вердикт.")
    elif level == "likely_fp":
        hints.append(
            "Скорее ложное срабатывание, но проверьте один раз вручную перед закрытием — "
            "иногда WAF маскирует реальную проблему."
        )
    cat = str(finding.get("category") or "").lower()
    if "sqli" in cat and level != "confirmed":
        hints.append("Подтвердите: sqlmap/curl с SLEEP или явная SQL-ошибка в ответе.")
    if "xss" in cat and level != "confirmed":
        hints.append("Подтвердите: payload отражается и выполняется в браузере (не только в HTML source).")
    return " ".join(hints)


def _finalize_confidence(result: dict[str, str], ev: dict[str, Any], finding: dict[str, Any]) -> dict[str, str]:
    w = _why_not_100(result["level"], result["reason"], ev, finding)
    if w:
        result = {**result, "why_not_100": w}
    return result


def confidence_for_finding(finding: dict[str, Any], ev: dict[str, Any]) -> dict[str, str]:
    """Return {level, reason, why_not_100?} where level is confirmed | unconfirmed | likely_fp."""
    if finding.get("false_positive") or ev.get("false_positive"):
        return _finalize_confidence(
            {"level": "likely_fp", "reason": "Находка помечена как false positive."},
            ev,
            finding,
        )

    triage = str(finding.get("triage_status") or "").lower()
    if triage == "confirmed":
        return {"level": "confirmed", "reason": "Оператор подтвердил находку (triage)."}
    if triage == "false_positive":
        return _finalize_confidence(
            {"level": "likely_fp", "reason": "Оператор пометил как false positive (triage)."},
            ev,
            finding,
        )
    if triage == "needs_client":
        return _finalize_confidence(
            {"level": "unconfirmed", "reason": "Нужна информация от заказчика для подтверждения."},
            ev,
            finding,
        )
    if triage == "investigating":
        return _finalize_confidence(
            {"level": "unconfirmed", "reason": "В расследовании — ожидается вердикт оператора/SOC."},
            ev,
            finding,
        )

    confirmed = ev.get("confirmed")
    anomalies = ev.get("anomalies") if isinstance(ev.get("anomalies"), list) else []
    types = {str(a.get("type") or "") for a in anomalies if a.get("type")}
    category = str(finding.get("category") or "").lower()
    payload = str(ev.get("payload") or ev.get("payload_used") or "")

    if confirmed is True or ev.get("proof"):
        return {
            "level": "confirmed",
            "reason": "Автоскан или активная проверка подтвердили сигнал (confirmed / proof).",
        }

    if types & {"reflection", "sql_error"}:
        return _finalize_confidence(
            {
                "level": "unconfirmed",
                "reason": "Сильный сигнал (отражение или SQL-ошибка) — нужен ручной PoC перед эскалацией.",
            },
            ev,
            finding,
        )

    if types == _WEAK_ONLY or (types and types <= _WEAK_ONLY):
        detail = ""
        for a in anomalies:
            if a.get("type") == "timing_anomaly" and a.get("detail"):
                detail = str(a["detail"])
                break
        sleep_hint = any(x in payload.lower() for x in ("sleep", "waitfor", "benchmark", "pg_sleep"))
        if not sleep_hint and "sqli" in category:
            return _finalize_confidence(
                {
                    "level": "likely_fp",
                    "reason": (
                        "Только задержка ответа без SQL-ошибки и без sleep-payload в скане. "
                        f"{detail or 'Часто WAF, сеть или нагрузка.'}"
                    ),
                },
                ev,
                finding,
            )
        return _finalize_confidence(
            {
                "level": "unconfirmed",
                "reason": f"Time-based сигнал; подтвердите SLEEP/WAITFOR вручную. {detail}".strip(),
            },
            ev,
            finding,
        )

    if types and types <= _MEDIUM_ONLY:
        return _finalize_confidence(
            {
                "level": "unconfirmed",
                "reason": "Изменение размера/кода без содержательного доказательства — нужен diff и baseline.",
            },
            ev,
            finding,
        )

    if confirmed is False:
        return _finalize_confidence(
            {
                "level": "likely_fp",
                "reason": "Сканер явно не подтвердил находку после контрольного запроса.",
            },
            ev,
            finding,
        )

    if ev.get("attack_type") in ("secrets_path", "content_secret") and ev.get("status") == 200:
        return _finalize_confidence(
            {
                "level": "unconfirmed",
                "reason": "HTTP 200 на чувствительный путь — проверьте, что это не SPA-shell.",
            },
            ev,
            finding,
        )

    return _finalize_confidence(
        {"level": "unconfirmed", "reason": "Требуется ручная проверка по конкретным шагам ниже."},
        ev,
        finding,
    )
