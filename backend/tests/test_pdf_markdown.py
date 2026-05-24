"""PDF markdown formatting tests."""

from app.reports.pdf_markdown import markdown_to_flowables, normalize_markdown_text
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph


def test_normalize_splits_inline_headers():
    raw = "Executive Summary ## Executive Summary The test of https://example.com revealed 7 findings. ## Top 5 Remediation Priorities 1. **Fix issue** - do it."
    out = normalize_markdown_text(raw)
    assert out.startswith("The test")
    assert "Top 5" in out


def test_markdown_to_flowables_headings_and_list():
    styles = getSampleStyleSheet()
    text = """## Overview
Paragraph one with **bold** text.

## Top priorities
1. **First** - fix this
2. **Second** - fix that
"""
    flowables = markdown_to_flowables(text, styles)
    assert any(isinstance(f, Paragraph) for f in flowables)
    assert len(flowables) >= 4
