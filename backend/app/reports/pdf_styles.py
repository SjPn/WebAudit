"""Shared PDF paragraph styles with Unicode fonts."""

from __future__ import annotations

from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet

from app.reports.pdf_fonts import register_pdf_fonts


def base_styles() -> tuple[object, str, str, str]:
    regular, bold, mono = register_pdf_fonts()
    styles = getSampleStyleSheet()
    for name in ("Normal", "Heading1", "Heading2", "Heading3", "Heading4", "Title"):
        if name in styles:
            styles[name].fontName = bold if name in ("Heading1", "Heading2", "Heading3", "Title") else regular
    return styles, regular, bold, mono


def body_style(parent, regular: str, **kwargs) -> ParagraphStyle:
    return ParagraphStyle(
        name=kwargs.pop("name", f"Body_{id(parent)}"),
        parent=parent,
        fontName=regular,
        **kwargs,
    )


def mono_style(parent, mono: str, **kwargs) -> ParagraphStyle:
    return ParagraphStyle(
        name=kwargs.pop("name", f"Mono_{id(parent)}"),
        parent=parent,
        fontName=mono,
        **kwargs,
    )
