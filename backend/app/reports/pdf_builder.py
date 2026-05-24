"""Branded PDF report (xalgorix-style) via ReportLab."""

from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import get_settings
from app.reports.pdf_activity import append_scan_activity_log
from app.reports.pdf_markdown import markdown_to_flowables

settings = get_settings()

SEVERITY_COLORS = {
    "critical": colors.HexColor("#ef4444"),
    "high": colors.HexColor("#f97316"),
    "medium": colors.HexColor("#eab308"),
    "low": colors.HexColor("#22c55e"),
    "info": colors.HexColor("#64748b"),
}


def _severity_style(severity: str, styles) -> ParagraphStyle:
    base = styles["Heading4"]
    color = SEVERITY_COLORS.get(severity.lower(), colors.HexColor("#94a3b8"))
    return ParagraphStyle(
        name=f"Finding_{severity}_{id(severity)}",
        parent=base,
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
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=22,
        textColor=colors.HexColor("#0ea5e9"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "Subtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#64748b"),
        alignment=TA_CENTER,
    )
    banner_style = ParagraphStyle(
        "Banner",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.white,
        backColor=colors.HexColor("#7f1d1d"),
        borderPadding=8,
        spaceAfter=14,
    )

    story: list = []

    logo_path = settings.report_logo_path
    if logo_path and Path(logo_path).is_file():
        img = Image(str(logo_path), width=4 * cm, height=1.2 * cm)
        img.hAlign = "CENTER"
        story.append(img)
        story.append(Spacer(1, 0.3 * cm))
    else:
        story.append(Paragraph("WEBAUDIT", title_style))
        story.append(Paragraph("Authorized Security Assessment", subtitle_style))
        story.append(Spacer(1, 0.4 * cm))

    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(
        Paragraph(
            "<b>AUTHORIZED SECURITY TEST REPORT</b><br/>"
            "Generated for authorized penetration testing only.",
            banner_style,
        )
    )
    story.append(Spacer(1, 0.2 * cm))

    meta_rows = [
        ["Target", target.base_url],
        ["Domain", target.domain],
        ["Scan ID", scan.id],
        ["Status", getattr(scan.status, "value", str(scan.status))],
        ["Generated", generated],
        ["Findings", str(len(findings))],
        ["HTTP events logged", str(scan_events_count)],
    ]
    if methodology_phases:
        meta_rows.append(["Methodology phases", ", ".join(methodology_phases[:12]) + ("…" if len(methodology_phases) > 12 else "")])

    meta_table = Table(meta_rows, colWidths=[4 * cm, 12 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 0.5 * cm))

    story.append(Paragraph("Executive Summary", styles["Heading2"]))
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
                "No AI executive summary. Review findings below.",
                styles["Normal"],
            )
        )
    story.append(Spacer(1, 0.4 * cm))

    # Severity breakdown
    counts: dict[str, int] = {}
    for f in findings:
        sev = getattr(f.severity, "value", str(f.severity)).lower()
        counts[sev] = counts.get(sev, 0) + 1
    if counts:
        story.append(Paragraph("Severity Overview", styles["Heading3"]))
        sev_table = Table(
            [["Severity", "Count"]] + [[k.upper(), str(v)] for k, v in sorted(counts.items())],
            colWidths=[6 * cm, 4 * cm],
        )
        sev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#94a3b8")),
                ]
            )
        )
        story.append(sev_table)
        story.append(Spacer(1, 0.4 * cm))

    if scan_events:
        append_scan_activity_log(story, scan_events, styles)
        story.append(Spacer(1, 0.4 * cm))

    story.append(Paragraph(f"Findings ({len(findings)})", styles["Heading2"]))
    for f in findings:
        sev = getattr(f.severity, "value", str(f.severity)).lower()
        confirmed = (f.evidence or {}).get("confirmed")
        conf_tag = " [VERIFIED]" if confirmed else ""
        title = f"[{sev.upper()}]{conf_tag} {f.title}"
        body = (
            f"<b>Category:</b> {f.category} &nbsp;|&nbsp; "
            f"<b>CVSS:</b> {f.cvss_score or 'N/A'}<br/>"
            f"{f.description}"
        )
        if f.reproduction_steps:
            steps = "<br/>".join(f"• {s}" for s in f.reproduction_steps[:5])
            body += f"<br/><b>Reproduction:</b><br/>{steps}"
        story.append(Paragraph(title, _severity_style(sev, styles)))
        story.append(Paragraph(body, styles["Normal"]))
        if f.ai_analysis:
            story.append(Paragraph("<b>AI analysis</b>", styles["Heading4"]))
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

            follow = checklist_for_finding(
                {
                    "title": f.title,
                    "category": f.category,
                    "description": f.description,
                }
            )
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
