"""Scan activity log section for PDF reports."""

from __future__ import annotations

import json
from collections import defaultdict

from reportlab.lib import colors
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Spacer

VERDICT_RU = {
    "secure": "Защищено",
    "vulnerable": "Проблема",
    "inconclusive": "Неясно",
    "info": "Информация",
}

def _escape_xml(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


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


def _detail(ev) -> dict:
    d = ev.detail
    return d if isinstance(d, dict) else {}


def _module_key(ev) -> str:
    d = _detail(ev)
    mod = d.get("module") or d.get("phase") or ev.event_type
    return str(mod)


def append_scan_activity_log(story: list, events: list, styles) -> None:
    if not events:
        return

    body = ParagraphStyle(
        "ActivityBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12,
        spaceAfter=4,
    )
    mono = ParagraphStyle(
        "ActivityMono",
        parent=body,
        fontName="Courier",
        fontSize=8,
        leading=10,
        leftIndent=8,
    )

    story.append(Spacer(1, 0.3))
    story.append(Paragraph("Журнал сканирования (пошаговый)", styles["Heading2"]))
    story.append(
        Paragraph(
            f"Всего событий: {len(events)}. Ниже — команды, ответы и обоснование по каждому шагу.",
            body,
        )
    )
    story.append(Spacer(1, 0.2))

    by_module: dict[str, list] = defaultdict(list)
    for ev in events:
        by_module[_module_key(ev)].append(ev)

    def _sort_key(m: str):
        t = by_module[m][0].created_at
        return (t is None, t or "")

    for mod in sorted(by_module.keys(), key=_sort_key):
        mod_events = by_module[mod]
        label = MODULE_RU.get(mod, mod.replace("_", " "))
        story.append(Paragraph(f"Модуль: {label} ({len(mod_events)})", styles["Heading3"]))

        for ev in mod_events:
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
                        f"<i>Анализ:</i> {_escape_xml(str(d['reasoning'])[:4000])}",
                        body,
                    )
                )
            if d.get("steps"):
                steps = d["steps"]
                if isinstance(steps, list):
                    for i, s in enumerate(steps[:12], 1):
                        story.append(Paragraph(f"{i}. {_escape_xml(str(s))}", body))
            cmd = d.get("command") or (
                f"{d.get('http_method', '')} {d.get('url', '')}".strip()
            )
            if cmd:
                story.append(Paragraph(f"Команда: {_escape_xml(str(cmd)[:500])}", mono))
            if d.get("request_summary"):
                story.append(
                    Paragraph(
                        f"Запрос: {_escape_xml(str(d['request_summary'])[:800])}",
                        mono,
                    )
                )
            if d.get("response_summary"):
                story.append(
                    Paragraph(
                        f"Ответ: {_escape_xml(str(d['response_summary'])[:800])}",
                        mono,
                    )
                )
            repro = d.get("reproduction")
            if isinstance(repro, list) and repro:
                story.append(Paragraph("<b>Воспроизведение:</b>", body))
                for step in repro[:8]:
                    story.append(Paragraph(f"• {_escape_xml(str(step))}", mono))
            result = d.get("result")
            if result and isinstance(result, dict) and result:
                try:
                    raw = json.dumps(result, ensure_ascii=False, indent=0)[:2500]
                except (TypeError, ValueError):
                    raw = str(result)[:2500]
                story.append(Paragraph(f"Данные: {_escape_xml(raw)}", mono))

            story.append(Spacer(1, 0.12))

        story.append(Spacer(1, 0.15))
