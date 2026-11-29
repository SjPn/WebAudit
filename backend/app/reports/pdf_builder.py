"""Branded PDF report (xalgorix-style) via ReportLab."""

from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import get_settings
from app.knowledge.report_templates import client_care_intro
from app.reports.pdf_activity import append_scan_activity_log
from app.reports.pdf_markdown import markdown_to_flowables
from app.reports.pdf_styles import base_styles

settings = get_settings()

SEVERITY_COLORS = {
    "critical": colors.HexColor("#ef4444"),
    "high": colors.HexColor("#f97316"),
    "medium": colors.HexColor("#eab308"),
    "low": colors.HexColor("#22c55e"),
    "info": colors.HexColor("#64748b"),
}


def _severity_style(severity: str, styles, bold: str) -> ParagraphStyle:
    base = styles["Heading4"]
    color = SEVERITY_COLORS.get(severity.lower(), colors.HexColor("#94a3b8"))
    return ParagraphStyle(
        name=f"Finding_{severity}_{id(severity)}",
        parent=base,
        fontName=bold,
        textColor=color,
        spaceAfter=4,
    )


def _escape_xml(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_pdf_report(
    output_path: Path,
    *,
    scan,
    target,
    findings: list,
    screenshots: list,
    executive_summary: str | None = None,
    ai_notes: list | None = None,
    methodology_phases: list[str] | None = None,
    scan_events_count: int = 0,
    scan_events: list | None = None,
) -> str:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=2 * cm,
        leftMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )
    styles, regular, bold, mono = base_styles()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontName=bold,
        fontSize=22,
        textColor=colors.HexColor("#0ea5e9"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontName=regular,
        fontSize=10,
        textColor=colors.HexColor("#64748b"),
        alignment=TA_CENTER,
    )
    banner_style = ParagraphStyle(
        "Banner",
        parent=styles["Normal"],
        fontName=regular,
        fontSize=9,
        textColor=colors.white,
        backColor=colors.HexColor("#7f1d1d"),
        borderPadding=8,
        spaceAfter=14,
    )
    care_style = ParagraphStyle(
        "ClientCare",
        parent=styles["Normal"],
        fontName=regular,
        fontSize=9,
        textColor=colors.HexColor("#14532d"),
        backColor=colors.HexColor("#dcfce7"),
        borderPadding=10,
        spaceAfter=12,
        leading=13,
    )
    mono_tag = f"<font face='{mono}'"

    story: list = []

    logo_path = settings.report_logo_path
    if logo_path and Path(logo_path).is_file():
        img = Image(str(logo_path), width=4 * cm, height=1.2 * cm)
        img.hAlign = "CENTER"
        story.append(img)
        story.append(Spacer(1, 0.3 * cm))
    else:
        story.append(Paragraph("WEBAUDIT", title_style))
        story.append(Paragraph("Отчёт по авторизованной проверке безопасности", subtitle_style))
        story.append(Spacer(1, 0.4 * cm))

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(
        Paragraph(
            "<b>ОТЧЁТ АВТОРИЗОВАННОЙ ПРОВЕРКИ</b><br/>"
            "Только для владельца сайта / уполномоченной команды. Не для публичной публикации уязвимостей.",
            banner_style,
        )
    )
    story.append(Spacer(1, 0.2 * cm))

    story.append(Paragraph(_escape_xml(client_care_intro()), care_style))
    story.append(Spacer(1, 0.25 * cm))

    meta_rows = [
        ["Цель (URL)", target.base_url],
        ["Домен", target.domain],
        ["ID скана", scan.id],
        ["Статус", getattr(scan.status, "value", str(scan.status))],
        ["Сформирован", generated],
        ["Находок", str(len(findings))],
        ["HTTP-событий в журнале", str(scan_events_count)],
    ]
    insert_at = 0
    client_name = getattr(target, "client_name", None)
    if client_name:
        meta_rows.insert(insert_at, ["Клиент", str(client_name)])
        insert_at += 1
    env = getattr(target, "environment", None)
    if env:
        meta_rows.insert(insert_at, ["Среда", str(env)])
    if methodology_phases:
        meta_rows.append(
            [
                "Фазы методики",
                ", ".join(methodology_phases[:12]) + ("…" if len(methodology_phases) > 12 else ""),
            ]
        )

    meta_table = Table(meta_rows, colWidths=[4 * cm, 12 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (-1, -1), regular),
                ("FONTNAME", (0, 0), (0, -1), bold),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 0.5 * cm))

    story.append(Paragraph("Краткое резюме", styles["Heading2"]))
    if executive_summary and executive_summary.strip():
        summary_blocks = markdown_to_flowables(executive_summary, styles)
        if summary_blocks:
            story.extend(summary_blocks)
        else:
            story.append(
                Paragraph(
                    _escape_xml(executive_summary[:12000]),
                    styles["Normal"],
                )
            )
    else:
        story.append(
            Paragraph(
                "AI-резюме не сформировано. Смотрите находки ниже — у каждой есть описание и шаги.",
                styles["Normal"],
            )
        )
    story.append(Spacer(1, 0.4 * cm))

    # Severity breakdown
    from app.knowledge.vuln_explain_ru import (
        category_label_ru,
        category_meaning_ru,
        severity_label_ru,
    )

    counts: dict[str, int] = {}
    for f in findings:
        sev = getattr(f.severity, "value", str(f.severity)).lower()
        counts[sev] = counts.get(sev, 0) + 1
    if counts:
        story.append(Paragraph("По критичности", styles["Heading3"]))
        sev_table = Table(
            [["Критичность", "Кол-во"]]
            + [[severity_label_ru(k), str(v)] for k, v in sorted(counts.items())],
            colWidths=[6 * cm, 4 * cm],
        )
        sev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, -1), regular),
                    ("FONTNAME", (0, 0), (-1, 0), bold),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                ]
            )
        )
        story.append(sev_table)
        story.append(Spacer(1, 0.4 * cm))

    story.append(Paragraph(f"Находки ({len(findings)})", styles["Heading2"]))
    for f in findings:
        sev = getattr(f.severity, "value", str(f.severity)).lower()
        confirmed = (f.evidence or {}).get("confirmed")
        conf_tag = " [подтверждено]" if confirmed else ""
        title = f"[{severity_label_ru(sev)}]{conf_tag} {_escape_xml(f.title)}"
        meaning = category_meaning_ru(f.category)
        body = (
            f"<b>Тип:</b> {_escape_xml(category_label_ru(f.category))} &nbsp;|&nbsp; "
            f"<b>CVSS:</b> {f.cvss_score or 'N/A'}<br/>"
        )
        if meaning:
            body += f"<b>Что это значит:</b> {_escape_xml(meaning)}<br/>"
        body += _escape_xml(f.description or "")
        ev = f.evidence or {}
        proof = ev.get("proof_of_exploit") or ev.get("proof_excerpt") or ev.get("proof")
        if isinstance(proof, str) and proof.strip():
            body += (
                f"<br/><b>Доказательство:</b><br/>"
                f"{mono_tag} size=8>{_escape_xml(proof[:1500])}</font>"
            )
        if f.reproduction_steps:
            steps = "<br/>".join(f"• {_escape_xml(s)}" for s in f.reproduction_steps[:5])
            body += f"<br/><b>Как воспроизвести:</b><br/>{steps}"
        excerpt = ev.get("excerpt") or ev.get("preview")
        if isinstance(excerpt, str) and excerpt.strip():
            cap = 4000
            snippet = excerpt[:cap]
            if len(excerpt) > cap:
                snippet += "\n… (truncated)"
            body += (
                f"<br/><b>Фрагмент ответа:</b><br/>"
                f"{mono_tag} size=8>{_escape_xml(snippet)}</font>"
            )
        story.append(Paragraph(title, _severity_style(sev, styles, bold)))
        story.append(Paragraph(body, styles["Normal"]))
        if f.ai_analysis:
            story.append(Paragraph("<b>Комментарий AI</b>", styles["Heading4"]))
            analysis_parts = markdown_to_flowables(str(f.ai_analysis), styles)
            if analysis_parts:
                story.extend(analysis_parts)
            else:
                story.append(
                    Paragraph(
                        f"<font size=9>{_escape_xml(str(f.ai_analysis)[:4000])}</font>",
                        styles["Normal"],
                    )
                )
        try:
            from app.knowledge.finding_checklist import checklist_for_finding
            from app.knowledge.finding_followup_enrich import enrich_followup_sync

            follow = checklist_for_finding(
                {
                    "title": f.title,
                    "category": f.category,
                    "description": f.description,
                    "evidence": f.evidence or {},
                    "reproduction_steps": f.reproduction_steps or [],
                }
            )
            follow = enrich_followup_sync(
                {
                    "title": f.title,
                    "category": f.category,
                    "description": f.description,
                    "evidence": f.evidence or {},
                    "reproduction_steps": f.reproduction_steps or [],
                },
                follow,
            )
            conf = follow.get("confidence") or {}
            if conf:
                story.append(
                    Paragraph(
                        f"<font size=9><b>Confidence:</b> {_escape_xml(str(conf.get('level', '')))} — "
                        f"{_escape_xml(str(conf.get('reason', ''))[:400])}</font>",
                        styles["Normal"],
                    )
                )
            if follow.get("context_note"):
                story.append(
                    Paragraph(
                        f"<font size=9><b>Scanner context:</b> {_escape_xml(str(follow['context_note'])[:800])}</font>",
                        styles["Normal"],
                    )
                )
            rd = follow.get("response_diff") or {}
            if rd.get("baseline") or rd.get("payload_response"):
                b, p, d = rd.get("baseline") or {}, rd.get("payload_response") or {}, rd.get("delta") or {}
                story.append(
                    Paragraph(
                        "<font size=9><b>Response diff</b><br/>"
                        f"Baseline: HTTP {b.get('status','?')}, {b.get('timing_ms','?')}ms, {b.get('content_length','?')}b<br/>"
                        f"Payload: HTTP {p.get('status','?')}, {p.get('timing_ms','?')}ms, {p.get('content_length','?')}b<br/>"
                        f"Delta: timing {d.get('timing_ms','?')}ms, size {d.get('content_length','?')}</font>",
                        styles["Normal"],
                    )
                )
            if follow.get("concrete_steps"):
                story.append(Paragraph("<b>Manual verification (concrete)</b>", styles["Heading4"]))
                for step in follow["concrete_steps"]:
                    title = _escape_xml(str(step.get("title", "")))
                    where = _escape_xml(str(step.get("inject_where", "")))
                    expect = _escape_xml(str(step.get("expect", "")))
                    payload = step.get("payload")
                    block = f"<b>{title}</b><br/>"
                    why = step.get("why")
                    if why:
                        block += f"Why: {_escape_xml(str(why)[:300])}<br/>"
                    block += f"Where: {where}<br/>"
                    if payload:
                        block += f"Payload: {_escape_xml(str(payload)[:200])}<br/>"
                    block += f"Expect: {expect}"
                    if_not = step.get("if_not_confirmed")
                    if if_not:
                        block += f"<br/>If not confirmed: {_escape_xml(str(if_not)[:300])}"
                    story.append(Paragraph(f"<font size=9>{block}</font>", styles["Normal"]))
            rem = follow.get("remediation") or {}
            if rem.get("fix_options") or rem.get("current_state_ru"):
                story.append(Paragraph("<b>Рекомендации по устранению</b>", styles["Heading4"]))
                if rem.get("caring_intro"):
                    story.append(
                        Paragraph(
                            f"<font size=9>{_escape_xml(str(rem['caring_intro'])[:600])}</font>",
                            styles["Normal"],
                        )
                    )
                if rem.get("priority_ru"):
                    story.append(
                        Paragraph(
                            f"<font size=9><b>Приоритет:</b> {_escape_xml(str(rem['priority_ru']))}</font>",
                            styles["Normal"],
                        )
                    )
                if rem.get("current_state_ru"):
                    story.append(
                        Paragraph(
                            f"<font size=9><b>Как сейчас:</b> {_escape_xml(str(rem['current_state_ru'])[:500])}</font>",
                            styles["Normal"],
                        )
                    )
                    snip_lines = [str(x) for x in (rem.get("vulnerable_snippet") or [])[:6] if str(x).strip()]
                    if snip_lines:
                        block = "<br/>".join(
                            f"{mono_tag} size=7>{_escape_xml(line[:280])}</font>" for line in snip_lines
                        )
                        story.append(Paragraph(f"<font size=9>{block}</font>", styles["Normal"]))
                for opt in (rem.get("fix_options") or [])[:3]:
                    block = f"<b>{_escape_xml(str(opt.get('title', '')))}</b>"
                    if opt.get("quick_win"):
                        block += " <i>(quick win)</i>"
                    block += "<br/>"
                    if opt.get("owner_role"):
                        block += f"<i>Owner:</i> {_escape_xml(str(opt['owner_role']))}<br/>"
                    block += f"{_escape_xml(str(opt.get('description', ''))[:400])}<br/>"
                    block += f"<i>Use case:</i> {_escape_xml(str(opt.get('use_case', ''))[:300])}<br/>"
                    for cmd in (opt.get("commands") or [])[:4]:
                        if cmd.strip():
                            block += f"{mono_tag} size=7>{_escape_xml(str(cmd)[:300])}</font><br/>"
                    story.append(Paragraph(f"<font size=9>{block}</font>", styles["Normal"]))
            if follow.get("items"):
                story.append(Paragraph("<b>Manual follow-up (checklist)</b>", styles["Heading4"]))
                bullets = "<br/>".join(
                    f"• {_escape_xml(str(it)[:200])}" for it in follow["items"][:6]
                )
                story.append(Paragraph(f"<font size=9>{bullets}</font>", styles["Normal"]))
        except ImportError:
            pass

    if ai_notes:
        story.append(Spacer(1, 0.4 * cm))
        story.append(Paragraph("AI Agent Notes", styles["Heading2"]))
        for note in ai_notes:
            agent = getattr(note, "agent_type", note.get("agent_type") if isinstance(note, dict) else "agent")
            content = getattr(note, "content", note.get("content") if isinstance(note, dict) else "")
            story.append(Paragraph(f"<b>{_escape_xml(str(agent))}</b>", styles["Heading3"]))
            note_blocks = markdown_to_flowables(str(content), styles)
            if note_blocks:
                story.extend(note_blocks)
            else:
                story.append(
                    Paragraph(f"<font size=9>{_escape_xml(str(content)[:12000])}</font>", styles["Normal"])
                )
            story.append(Spacer(1, 0.2 * cm))

    if screenshots:
        story.append(Spacer(1, 0.3 * cm))
        story.append(Paragraph("Screenshots", styles["Heading3"]))
        for s in screenshots[:10]:
            story.append(Paragraph(f"• {s.caption}: {s.file_path}", styles["Normal"]))

    if scan_events:
        story.append(Spacer(1, 0.4 * cm))
        append_scan_activity_log(story, scan_events, styles)

    # Coverage honesty appendix (from scan.config or computed on build)
    try:
        from app.knowledge.coverage_score import build_coverage_report

        cfg = getattr(scan, "config", None) or {}
        coverage = cfg.get("coverage") if isinstance(cfg, dict) else None
        if not isinstance(coverage, dict) or "score" not in coverage:
            coverage = build_coverage_report(
                cfg if isinstance(cfg, dict) else {},
                phases=getattr(scan, "phases", None) or {},
            )
        if coverage:
            story.append(Spacer(1, 0.4 * cm))
            story.append(Paragraph("Coverage appendix", styles["Heading2"]))
            story.append(
                Paragraph(
                    _escape_xml(
                        str(coverage.get("summary") or f"Coverage score: {coverage.get('score', 0)}/100")
                    ),
                    styles["Normal"],
                )
            )
            gaps = coverage.get("gaps") or []
            if gaps:
                story.append(Paragraph("<b>Gaps</b>", styles["Heading4"]))
                for g in gaps[:12]:
                    label = g.get("hint") or g.get("label") or g.get("id")
                    story.append(
                        Paragraph(
                            f"• {_escape_xml(str(label)[:240])}",
                            styles["Normal"],
                        )
                    )
            checked = coverage.get("checked") or []
            if checked:
                story.append(Paragraph("<b>Checked</b>", styles["Heading4"]))
                for c in checked[:12]:
                    story.append(
                        Paragraph(
                            f"• {_escape_xml(str(c.get('label') or c.get('id'))[:240])}",
                            styles["Normal"],
                        )
                    )
    except Exception:
        pass

    story.append(Spacer(1, 0.5 * cm))
    story.append(
        Paragraph(
            f"<i>Report produced by {settings.app_name}. "
            f"Do not distribute outside authorized engagement.</i>",
            subtitle_style,
        )
    )

    doc.build(story)
    return str(output_path)
