"""Register Unicode-capable fonts for ReportLab PDF (Cyrillic + Latin)."""

from __future__ import annotations

import os
from pathlib import Path

from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

PDF_FONT = "WEBAUDIT"
PDF_FONT_BOLD = "WEBAUDIT-Bold"
PDF_FONT_MONO = "WEBAUDITMono"

_REGISTERED = False


def _font_candidates() -> list[tuple[str, str]]:
    windir = os.environ.get("WINDIR", "C:\\Windows")
    fonts = Path(windir) / "Fonts"
    return [
        ("regular", str(fonts / "arial.ttf")),
        ("bold", str(fonts / "arialbd.ttf")),
        ("mono", str(fonts / "consola.ttf")),
        ("regular", str(fonts / "DejaVuSans.ttf")),
        ("bold", str(fonts / "DejaVuSans-Bold.ttf")),
        ("mono", str(fonts / "DejaVuSansMono.ttf")),
    ]


def register_pdf_fonts() -> tuple[str, str, str]:
    """Register TTF fonts once; return (regular, bold, mono) font names."""
    global _REGISTERED
    if _REGISTERED:
        return PDF_FONT, PDF_FONT_BOLD, PDF_FONT_MONO

    found: dict[str, str] = {}
    for kind, path in _font_candidates():
        if kind in found or not Path(path).is_file():
            continue
        found[kind] = path

    if "regular" in found:
        pdfmetrics.registerFont(TTFont(PDF_FONT, found["regular"]))
        bold_path = found.get("bold", found["regular"])
        pdfmetrics.registerFont(TTFont(PDF_FONT_BOLD, bold_path))
        mono_path = found.get("mono", found["regular"])
        pdfmetrics.registerFont(TTFont(PDF_FONT_MONO, mono_path))
        pdfmetrics.registerFontFamily(
            PDF_FONT,
            normal=PDF_FONT,
            bold=PDF_FONT_BOLD,
            italic=PDF_FONT,
            boldItalic=PDF_FONT_BOLD,
        )
        _REGISTERED = True
        return PDF_FONT, PDF_FONT_BOLD, PDF_FONT_MONO

    _REGISTERED = True
    return "Helvetica", "Helvetica-Bold", "Courier"
