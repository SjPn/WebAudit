"""Scan activity log section for PDF reports."""

from __future__ import annotations

import json
from collections import defaultdict

from reportlab.lib import colors
from reportlab.platypus import Paragraph, Spacer

from app.reports.pdf_fonts import register_pdf_fonts
from app.reports.pdf_styles import body_style, mono_style

VERDICT_RU = {
    "secure": "Защищено",
    "vulnerable": "Проблема",
    "inconclusive": "Неясно",
    "info": "Информация",
}

MODULE_RU = {
    "recon": "Разведка",
    "waf_detect": "WAF / CDN",
    "crawl": "Краулинг",
    "dir_discovery": "Поиск путей",
    "security": "Безопасность и политики",
    "secrets": "Секреты и файлы",
    "active": "Активные атаки",
    "fuzz": "Fuzz / инъекции",
    "fuzz_verify": "Проверка fuzz",
    "oob": "OOB blind",
    "nuclei": "Nuclei",
    "idor": "IDOR / BOLA",
    "browser": "Browser DAST",
}

PDF_MAX_EVENTS_PER_MODULE = 18
PDF_MAX_TOTAL_EVENTS = 45


def _escape_xml(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _detail(ev) -> dict:
    d = ev.detail
    return d if isinstance(d, dict) else {}


def _module_key(ev) -> str:
    d = _detail(ev)
    mod = d.get("module") or d.get("phase") or ev.event_type
    return str(mod)


def _is_routine_noise(ev) -> bool:
    """Skip repetitive secure probes and fuzz progress — unreadable in PDF."""
    d = _detail(ev)
    mod = _module_key(ev)
    rr = str(d.get("result_role") or "")
    verdict = str(d.get("verdict") or "").lower()
    msg = (ev.message or "").lower()

    if mod == "fuzz" and rr == "progress":
        return True
    if rr == "probe" and verdict in ("secure", "info"):
        if any(
            token in msg
            for token in (
                "404",
                "not publicly",
                "not found",
                "не найден",
                "не доступен",
                "защищ",
            )
        ):
            return True
    return False


def _event_priority(ev) -> int:
    """Lower = more important; summaries and findings first."""
    d = _detail(ev)
    rr = str(d.get("result_role") or "")
    verdict = str(d.get("verdict") or "").lower()
    if rr == "summary":
        return 0
    if verdict == "vulnerable":
        return 1
    if verdict == "inconclusive":
        return 2
    if rr == "finding":
        return 3
    if d.get("reasoning"):
        return 4
    return 5


def _line(story: list, label: str, value: str, style) -> None:
    if not value:
        return
    story.append(
        Paragraph(
            f"<b>{_escape_xml(label)}:</b> {_escape_xml(value[:2000])}",
            style,
        )
    )


def _append_result_human(
    story: list, result: dict, body, mono, *, result_role: str | None = None
) -> None:
    """Readable activity result — avoid raw JSON (confusing; XSS breaks PDF XML)."""
    role = str(result_role or result.get("result_role") or "")
    kind = str(result.get("kind") or "")

    if role == "progress" or result.get("threat_type") or kind == "fuzz":
        story.append(Paragraph("<b>Параметры проверки</b> (не ответ сервера):", body))
        _line(story, "Тип", str(result.get("threat_type", "")), body)
        _line(story, "Параметр", str(result.get("parameter", "")), body)
        if result.get("payload_index") and result.get("payloads_total"):
            _line(
                story,
                "Payload",
                f"{result.get('payload_index')} / {result.get('payloads_total')}",
                body,
            )
        elif result.get("payloads_planned"):
            _line(story, "Payload в словаре", str(result.get("payloads_planned")), body)
        _line(story, "Шаблон", str(result.get("payload_description", "")), body)
        pay = result.get("current_payload")
        if pay:
            story.append(Paragraph("<b>Сейчас подставляется:</b>", body))
            story.append(Paragraph(_escape_xml(str(pay)[:1200]), mono))
        _line(story, "Запрос", str(result.get("request_preview", "")), mono)
        if result.get("anomaly"):
            types = result.get("anomaly_types") or []
            _line(
                story,
                "Аномалия",
                ", ".join(str(t) for t in types) if isinstance(types, list) else "да",
                body,
            )
        return

    if role == "probe" or result.get("path") or result.get("header"):
        story.append(Paragraph("<b>Результат одной проверки:</b>", body))
        _line(story, "Путь", str(result.get("path", "")), body)
        if result.get("status") is not None:
            _line(story, "HTTP", str(result.get("status")), body)
        _line(story, "Заголовок", str(result.get("header", "")), body)
        if result.get("present") is not None:
            _line(story, "Присутствует", "да" if result.get("present") else "нет", body)
        return

    if result.get("subdomains_count") is not None or result.get("findings_count") is not None:
        story.append(Paragraph("<b>Итог модуля:</b>", body))
        for key, label in (
            ("subdomains_count", "Поддомены"),
            ("endpoints_discovered", "Endpoints"),
            ("findings_count", "Находок"),
            ("anomalies_found", "Аномалий fuzz"),
            ("endpoints_tested", "Endpoints проверено"),
        ):
            if result.get(key) is not None:
                _line(story, label, str(result[key]), body)
        hosts = result.get("subdomains") or result.get("discovered_hosts")
        if isinstance(hosts, list) and hosts:
            _line(story, "Хосты (выборка)", ", ".join(str(h) for h in hosts[:8]), mono)
        return

    try:
        raw = json.dumps(result, ensure_ascii=False, indent=0)[:1500]
    except (TypeError, ValueError):
        raw = str(result)[:1500]
    story.append(Paragraph(f"Данные: {_escape_xml(raw)}", mono))


def _append_event(story: list, ev, body, mono) -> None:
    d = _detail(ev)
    verdict = VERDICT_RU.get(str(d.get("verdict", "info")), "Информация")
    ts = ""
    if ev.created_at:
        ts = ev.created_at.strftime("%H:%M:%S") + " · "

    story.append(
        Paragraph(
            f"<b>{_escape_xml(ts + ev.message)}</b> "
            f"<font color='#64748b'>[{verdict}]</font>",
            body,
        )
    )
    if d.get("step") and d.get("step") != ev.message:
        story.append(Paragraph(f"Шаг: {_escape_xml(str(d['step']))}", body))
    if d.get("reasoning"):
        story.append(
            Paragraph(
                f"<i>Анализ:</i> {_escape_xml(str(d['reasoning'])[:2000])}",
                body,
            )
        )
    rr = d.get("result_role")
    if rr == "progress":
        story.append(
            Paragraph(
                "<font color='#64748b'><i>План/прогресс проверки, не ответ сайта.</i></font>",
                body,
            )
        )
    elif rr == "summary":
        story.append(
            Paragraph(
                "<font color='#64748b'><i>Итог фазы модуля.</i></font>",
                body,
            )
        )
    if d.get("steps"):
        steps = d["steps"]
        if isinstance(steps, list):
            for i, s in enumerate(steps[:8], 1):
                story.append(Paragraph(f"{i}. {_escape_xml(str(s))}", body))
    cmd = d.get("command") or (f"{d.get('http_method', '')} {d.get('url', '')}".strip())
    if cmd:
        story.append(Paragraph(f"Команда: {_escape_xml(str(cmd)[:500])}", mono))
    if d.get("request_summary"):
        story.append(
            Paragraph(
                f"Запрос: {_escape_xml(str(d['request_summary'])[:600])}",
                mono,
            )
        )
    if d.get("response_summary"):
        story.append(
            Paragraph(
                f"Ответ: {_escape_xml(str(d['response_summary'])[:600])}",
                mono,
            )
        )
    repro = d.get("reproduction")
    if isinstance(repro, list) and repro:
        story.append(Paragraph("<b>Воспроизведение:</b>", body))
        for step in repro[:6]:
            story.append(Paragraph(f"• {_escape_xml(str(step))}", mono))
    result = d.get("result")
    if result and isinstance(result, dict) and result:
        _append_result_human(
            story, result, body, mono, result_role=str(d.get("result_role") or "")
        )
    story.append(Spacer(1, 0.1))


def append_scan_activity_log(story: list, events: list, styles) -> None:
    if not events:
        return

    regular, bold, mono_name = register_pdf_fonts()
    body = body_style(
        styles["Normal"],
        regular,
        name="ActivityBody",
        fontSize=9,
        leading=12,
        spaceAfter=4,
    )
    mono = mono_style(
        body,
        mono_name,
        name="ActivityMono",
        fontSize=8,
        leading=10,
        leftIndent=8,
    )

    noise_total = sum(1 for ev in events if _is_routine_noise(ev))
    visible_all = [ev for ev in events if not _is_routine_noise(ev)]
    truncated_total = max(0, len(visible_all) - PDF_MAX_TOTAL_EVENTS)
    if truncated_total:
        visible_all = sorted(visible_all, key=_event_priority)[:PDF_MAX_TOTAL_EVENTS]

    story.append(Spacer(1, 0.3))
    story.append(Paragraph("Журнал сканирования (краткий)", styles["Heading2"]))
    intro = (
        f"Всего событий в скане: {len(events)}. "
        f"В PDF — только важные шаги и итоги модулей "
        f"(рутинные 404/прогресс fuzz скрыты: {noise_total}). "
        "Полный поток — в UI Live."
    )
    if truncated_total:
        intro += f" Показано {len(visible_all)} из {len(visible_all) + truncated_total} значимых."
    story.append(Paragraph(intro, body))
    story.append(Spacer(1, 0.15))

    by_module: dict[str, list] = defaultdict(list)
    for ev in visible_all:
        by_module[_module_key(ev)].append(ev)

    def _sort_key(m: str):
        t = by_module[m][0].created_at
        return (t is None, t or "")

    for mod in sorted(by_module.keys(), key=_sort_key):
        mod_events = sorted(by_module[mod], key=_event_priority)
        mod_noise = sum(1 for ev in events if _module_key(ev) == mod and _is_routine_noise(ev))
        label = MODULE_RU.get(mod, mod.replace("_", " "))
        story.append(
            Paragraph(
                f"Модуль: {label} ({len(mod_events)} в отчёте)",
                styles["Heading3"],
            )
        )
        if mod_noise:
            story.append(
                Paragraph(
                    f"<font color='#64748b'><i>Скрыто рутинных проверок: {mod_noise} "
                    "(типовые 404 / прогресс fuzz).</i></font>",
                    body,
                )
            )

        shown = mod_events[:PDF_MAX_EVENTS_PER_MODULE]
        hidden_mod = len(mod_events) - len(shown)
        for ev in shown:
            _append_event(story, ev, body, mono)
        if hidden_mod:
            story.append(
                Paragraph(
                    f"<font color='#64748b'><i>… ещё {hidden_mod} событий этого модуля — см. Live.</i></font>",
                    body,
                )
            )
        story.append(Spacer(1, 0.12))
