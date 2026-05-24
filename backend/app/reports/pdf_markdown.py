"""Convert AI markdown-ish text into ReportLab flowables."""

from __future__ import annotations

import re

from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import Paragraph, Spacer


def escape_xml(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def md_inline_to_html(text: str) -> str:
    text = escape_xml(text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"`([^`]+)`", r"<font face='Courier'>\1</font>", text)
    return text


def normalize_markdown_text(text: str) -> str:
    """Insert line breaks before headers; drop duplicate Executive Summary title."""
    text = (text or "").strip()
    if not text:
        return ""
    text = re.sub(r"\s+(#{1,3}\s+)", r"\n\n\1", text)
    text = re.sub(r"^(#+\s*)?Executive Summary\s*", "", text, count=1, flags=re.IGNORECASE)
    text = re.sub(r"^#+\s*Executive Summary\s*", "", text, flags=re.IGNORECASE)
    return text.strip()


def markdown_to_flowables(text: str, styles) -> list:
    """Parse markdown-lite content into Paragraph / Spacer flowables."""
    text = normalize_markdown_text(text)
    if not text:
        return []

    body = ParagraphStyle(
        "MdBody",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        spaceAfter=8,
    )
    h2 = ParagraphStyle(
        "MdH2",
        parent=styles["Heading2"],
        fontSize=13,
        leading=16,
        spaceBefore=10,
        spaceAfter=6,
    )
    h3 = ParagraphStyle(
        "MdH3",
        parent=styles["Heading3"],
        fontSize=11,
        leading=14,
        spaceBefore=8,
        spaceAfter=4,
    )
    list_style = ParagraphStyle(
        "MdList",
        parent=body,
        leftIndent=18,
        bulletIndent=8,
        spaceAfter=4,
    )

    flowables: list = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line:
            continue

        if line.startswith("### "):
            flowables.append(Paragraph(md_inline_to_html(line[4:].strip()), h3))
            continue
        if line.startswith("## "):
            flowables.append(Paragraph(md_inline_to_html(line[3:].strip()), h2))
            continue
        if line.startswith("# "):
            flowables.append(Paragraph(md_inline_to_html(line[2:].strip()), h2))
            continue

        if re.match(r"^\d+\.\s+", line):
            items: list[str] = [re.sub(r"^\d+\.\s+", "", line)]
            while i < len(lines):
                nxt = lines[i].strip()
                if not nxt or nxt.startswith("#") or not re.match(r"^\d+\.\s+", nxt):
                    break
                items.append(re.sub(r"^\d+\.\s+", "", nxt))
                i += 1
            for item in items:
                flowables.append(Paragraph(f"• {md_inline_to_html(item)}", list_style))
            continue

        if line.startswith(("- ", "* ", "• ")):
            items = [line[2:].strip()]
            while i < len(lines):
                nxt = lines[i].strip()
                if not nxt or not nxt.startswith(("- ", "* ", "• ")):
                    break
                items.append(nxt[2:].strip())
                i += 1
            for item in items:
                flowables.append(Paragraph(f"• {md_inline_to_html(item)}", list_style))
            continue

        para_parts = [line]
        while i < len(lines):
            nxt = lines[i].strip()
            if not nxt:
                i += 1
                break
            if nxt.startswith("#") or re.match(r"^\d+\.\s+", nxt) or nxt.startswith(("- ", "* ")):
                break
            para_parts.append(nxt)
            i += 1
        paragraph = " ".join(para_parts)
        if paragraph:
            flowables.append(Paragraph(md_inline_to_html(paragraph), body))

    return flowables
