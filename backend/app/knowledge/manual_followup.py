"""Concrete manual verification steps derived from finding evidence."""

from __future__ import annotations

from typing import Any

from app.knowledge.manual_playbooks import (
    MAX_PLAYBOOK_STEPS,
    PlaybookCtx,
    _inject_url,
    _request_line,
    resolve_playbook_key,
    run_playbook,
    step,
    summary_for_category,
)

_ANOMALY_EXPECTATIONS: dict[str, str] = {
    "timing_anomaly": (
        "Время ответа заметно выше baseline (часто >3× + ~2 с). "
        "Повторите с безобидным значением того же параметра — задержка должна исчезнуть."
    ),
    "sql_error": (
        "В теле ответа появляются признаки SQL-ошибки: syntax, mysql, postgresql, sqlite, odbc, ora-."
    ),
    "reflection": (
        "Ваш payload отражается в HTML/JSON без экранирования. "
        "Проверьте отражение в браузере и возможный XSS."
    ),
    "status_code": (
        "HTTP-код ответа отличается от baseline при том же endpoint и методе."
    ),
    "length_anomaly": (
        "Размер тела ответа сильно отличается от baseline (>20% и >100 байт)."
    ),
}

_CONTROL_VALUES = ("1", "test", "aaa")

# Titles replaced by category playbooks (avoid duplicate generic hints).
_GENERIC_ANOMALY_TITLES = frozenset(
    {
        "Подтвердить time-based SQLi / задержку",
        "Проверить отражение в ответе",
        "Проверить SQL-ошибку в теле",
    }
)


def scanner_context_for_finding(finding: dict[str, Any]) -> str | None:
    """Plain-language summary of what the scanner reported (for manual follow-up intro)."""
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}
    title = str(finding.get("title") or "").strip()
    category = str(finding.get("category") or "").strip()
    desc = str(finding.get("description") or "").strip()
    param = ev.get("parameter") or ev.get("param")
    payload = ev.get("payload") or ev.get("payload_used")
    confirmed = ev.get("confirmed")
    timing_ms = ev.get("timing_ms")
    status = ev.get("status")
    anomalies = ev.get("anomalies") if isinstance(ev.get("anomalies"), list) else []

    parts: list[str] = []
    if title:
        parts.append(f"Что нашёл сканер: {title}.")
    if category:
        parts.append(f"Категория: {category}.")
    if confirmed is True:
        parts.append("Автоматическая проверка подтвердила сигнал — повторите для отчёта и PoC.")
    elif confirmed is False:
        parts.append(
            "Автоматическая проверка не подтвердила находку — высок риск false positive; "
            "ручные шаги обязательны перед эскалацией."
        )
    if param and payload:
        parts.append(f"Точка входа: параметр `{param}`, payload сканера: `{payload}`.")
    elif ev.get("url"):
        parts.append(f"URL: {ev.get('url')}.")
    if anomalies:
        types = [str(a.get("type") or "") for a in anomalies[:4]]
        details = [str(a.get("detail") or "").strip() for a in anomalies[:2] if a.get("detail")]
        parts.append(f"Аномалии: {', '.join(t for t in types if t)}.")
        parts.extend(d for d in details if d)
    if timing_ms is not None:
        parts.append(f"Время ответа при срабатывании: ~{timing_ms} ms.")
    if status is not None:
        parts.append(f"HTTP {status}.")
    if desc and desc not in " ".join(parts):
        parts.append(desc[:300] + ("…" if len(desc) > 300 else ""))
    return " ".join(parts) if parts else None


def concrete_followup_for_finding(finding: dict[str, Any]) -> list[dict[str, Any]]:
    """Build operator-facing verification steps from stored finding fields."""
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}

    url = str(ev.get("url") or ev.get("request_url") or "").strip()
    method = str(ev.get("method") or "GET").upper()
    param = str(ev.get("parameter") or ev.get("param") or "").strip()
    payload = str(ev.get("payload") or ev.get("payload_used") or "").strip()
    anomalies = ev.get("anomalies") if isinstance(ev.get("anomalies"), list) else []
    path = str(ev.get("path") or "").strip()
    status = ev.get("status")
    timing_ms = ev.get("timing_ms")
    confirmed = ev.get("confirmed")
    anomaly_types = {str(a.get("type") or "") for a in anomalies}

    ctx = PlaybookCtx(
        finding=finding,
        ev=ev,
        url=url,
        method=method,
        param=param,
        payload=payload,
        path=path,
        status=status,
        timing_ms=timing_ms,
        confirmed=confirmed,
        anomalies=anomalies,
        anomaly_types=anomaly_types,
    )

    steps: list[dict[str, Any]] = []
    playbook_key = resolve_playbook_key(finding, ev)

    # --- Fuzz / param injection: repeat scan + baseline ---
    if url and param:
        inject_where = f"{method} query/body parameter `{param}` на {url}"
        if payload:
            steps.append(
                step(
                    title="Повторить автоматическую попытку",
                    inject_where=inject_where,
                    payload=payload,
                    expect=_expect_from_anomalies(anomalies, timing_ms=timing_ms, status=status),
                    why="Сверяемся с тем, что зафиксировал сканер — без повтора нельзя отличить FP от реальной уязвимости.",
                    if_not_confirmed="Аномалия не воспроизводится → вероятно сеть/WAF/случайная задержка; задокументируйте и закройте или снизьте severity.",
                    command=_request_line(method, url, param, payload),
                )
            )
            for ctrl in _CONTROL_VALUES:
                if ctrl == payload:
                    continue
                steps.append(
                    step(
                        title="Контрольный запрос (baseline)",
                        inject_where=f"{method} параметр `{param}` на том же URL",
                        payload=ctrl,
                        expect=(
                            "Ответ без аномалий: время/размер/код близки к обычному запросу. "
                            "Если задержка есть только на боевом payload — сигнал правдоподобен."
                        ),
                        why="Baseline нужен, чтобы доказать, что эффект вызывает именно payload, а не медленный сервер.",
                        if_not_confirmed="Baseline тоже медленный → timing-сигнал ненадёжен; не ставьте critical по одному замеру.",
                        command=_request_line(method, url, param, ctrl),
                    )
                )
                break

        if not playbook_key:
            for an in anomalies[:3]:
                atype = str(an.get("type") or "")
                detail = str(an.get("detail") or "").strip()
                if atype == "timing_anomaly" and payload:
                    steps.append(
                        step(
                            title="Подтвердить time-based SQLi / задержку",
                            inject_where=inject_where,
                            payload=payload,
                            expect=(
                                (detail + ". ") if detail else ""
                            )
                            + _ANOMALY_EXPECTATIONS["timing_anomaly"]
                            + (
                                " Автоскан пометил как неподтверждённое — нужен ручной повтор."
                                if confirmed is False
                                else ""
                            ),
                        )
                    )
                elif atype == "reflection" and payload:
                    steps.append(
                        step(
                            title="Проверить отражение в ответе",
                            inject_where=inject_where,
                            payload=payload,
                            expect=_ANOMALY_EXPECTATIONS["reflection"],
                        )
                    )
                elif atype == "sql_error":
                    steps.append(
                        step(
                            title="Проверить SQL-ошибку в теле",
                            inject_where=inject_where,
                            payload=payload or "(любой SQLi payload из скана)",
                            expect=_ANOMALY_EXPECTATIONS["sql_error"],
                        )
                    )

    # --- Category playbook (all finding types) ---
    playbook_steps = run_playbook(playbook_key, ctx)
    if playbook_key and url and param:
        steps = [s for s in steps if s.get("title") not in _GENERIC_ANOMALY_TITLES]
    steps.extend(playbook_steps)

    # Deduplicate by title+payload
    seen: set[tuple[str, str]] = set()
    unique: list[dict[str, Any]] = []
    for s in steps:
        key = (str(s.get("title") or ""), str(s.get("payload") or ""))
        if key in seen:
            continue
        seen.add(key)
        unique.append(s)

    return unique[:MAX_PLAYBOOK_STEPS]


def _expect_from_anomalies(
    anomalies: list[dict],
    *,
    timing_ms: Any = None,
    status: Any = None,
) -> str:
    if not anomalies:
        parts: list[str] = []
        if timing_ms is not None:
            parts.append(f"Зафиксировано время ответа ~{timing_ms} ms.")
        if status is not None:
            parts.append(f"HTTP {status}.")
        return " ".join(parts) or "Ответ отличается от baseline по времени, размеру или коду."
    bits: list[str] = []
    for an in anomalies:
        atype = str(an.get("type") or "")
        detail = str(an.get("detail") or "").strip()
        hint = _ANOMALY_EXPECTATIONS.get(atype, "")
        chunk = detail or hint or atype
        if chunk and chunk not in bits:
            bits.append(chunk)
    return " ".join(bits)


def summarize_concrete_steps(steps: list[dict[str, Any]], *, finding: dict[str, Any] | None = None) -> str | None:
    if not steps:
        return None
    if finding:
        ev = finding.get("evidence") or {}
        key = resolve_playbook_key(finding, ev if isinstance(ev, dict) else {})
        custom = summary_for_category(key, finding)
        if custom:
            return custom
    first = steps[0]
    where = first.get("inject_where", "")
    payload = first.get("payload")
    expect = first.get("expect", "")
    intro = "Конкретная ручная проверка: "
    if payload:
        intro += f"подставьте `{payload}` в {where}. "
    else:
        intro += f"{where}. "
    if expect:
        intro += f"Ожидайте: {expect[:220]}"
        if len(expect) > 220:
            intro += "…"
    return intro.strip()
