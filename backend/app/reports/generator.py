"""HTML, Markdown, and JSON report generator."""

import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Template
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.storage.models import Finding, Scan, ScanEvent, Screenshot, Target

settings = get_settings()

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>WEBAUDIT Report - {{ target.domain }}</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 1200px; margin: 0 auto; padding: 2rem; background: #0f172a; color: #e2e8f0; }
    .banner { background: #7f1d1d; border: 2px solid #ef4444; padding: 1rem; border-radius: 8px; margin-bottom: 2rem; }
    h1 { color: #38bdf8; }
    .finding { background: #1e293b; border-left: 4px solid {{ severity_color }}; padding: 1rem; margin: 1rem 0; border-radius: 4px; }
    .critical { border-color: #ef4444; }
    .high { border-color: #f97316; }
    .medium { border-color: #eab308; }
    .low { border-color: #22c55e; }
    .info { border-color: #64748b; }
    table { width: 100%; border-collapse: collapse; }
    th, td { padding: 0.5rem; border: 1px solid #334155; text-align: left; }
    th { background: #1e293b; }
  </style>
</head>
<body>
  <div class="banner">
    <strong>AUTHORIZED SECURITY TEST REPORT</strong><br>
    This report was generated for authorized penetration testing only.
    Target: {{ target.domain }} | Scan ID: {{ scan.id }} | Generated: {{ generated_at }}
  </div>
  <h1>Security Assessment Report</h1>
  <p><strong>Target:</strong> {{ target.base_url }}</p>
  <p><strong>Status:</strong> {{ scan.status.value }}</p>
  <p><strong>Findings:</strong> {{ findings|length }}</p>

  <h2>Executive Summary</h2>
  <p>{{ executive_summary or "No AI summary available." }}</p>

  <h2>Findings</h2>
  {% for f in findings %}
  <div class="finding {{ f.severity.value }}">
    <h3>[{{ f.severity.value|upper }}] {{ f.title }}</h3>
    <p><strong>Category:</strong> {{ f.category }} | <strong>CVSS:</strong> {{ f.cvss_score or 'N/A' }}</p>
    <p>{{ f.description }}</p>
    {% if f.reproduction_steps %}
    <h4>Reproduction Steps</h4>
    <ol>{% for step in f.reproduction_steps %}<li>{{ step }}</li>{% endfor %}</ol>
    {% endif %}
    {% if f.ai_analysis %}
    <h4>AI Analysis</h4>
    <pre>{{ f.ai_analysis }}</pre>
    {% endif %}
  </div>
  {% endfor %}

  {% if ai_notes %}
  <h2>AI Agent Notes</h2>
  {% for note in ai_notes %}
  <h3>{{ note.agent_type }}</h3>
  <pre>{{ note.content }}</pre>
  {% endfor %}
  {% endif %}

  <h2>Screenshots</h2>
  <ul>{% for s in screenshots %}<li>{{ s.caption }}: {{ s.file_path }}</li>{% endfor %}</ul>
</body>
</html>"""

MARKDOWN_TEMPLATE = """# WEBAUDIT Security Report

> **AUTHORIZED TESTING ONLY** — {{ target.domain }}

- **Target:** {{ target.base_url }}
- **Scan ID:** {{ scan.id }}
- **Generated:** {{ generated_at }}
- **Status:** {{ scan.status.value }}

## Executive Summary

{{ executive_summary or "No AI summary available." }}

## Findings ({{ findings|length }})

{% for f in findings %}
### [{{ f.severity.value|upper }}] {{ f.title }}

- **Category:** {{ f.category }}
- **CVSS:** {{ f.cvss_score or 'N/A' }}
- {{ f.description }}

{% if f.reproduction_steps %}
**Reproduction:**
{% for step in f.reproduction_steps %}
1. {{ step }}
{% endfor %}
{% endif %}

{% if f.ai_analysis %}
**AI analysis:**
{{ f.ai_analysis }}

{% endif %}
---
{% endfor %}

{% if ai_notes %}
## AI Agent Notes

{% for note in ai_notes %}
### {{ note.agent_type }}

{{ note.content }}

{% endfor %}
{% endif %}
"""


class ReportGenerator:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.output_dir = Path(settings.reports_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    async def generate(
        self,
        scan_id: str,
        format: str = "html",
        executive_summary: str | None = None,
    ) -> str:
        scan, target, findings, screenshots = await self._load_data(scan_id)
        ai_notes = await self._load_ai_notes(scan_id)
        if executive_summary is None:
            executive_summary = await self._ai_executive_summary(ai_notes)
        context = {
            "scan": scan,
            "target": target,
            "findings": findings,
            "screenshots": screenshots,
            "ai_notes": ai_notes,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "executive_summary": executive_summary,
            "severity_color": "#ef4444",
        }

        if format == "sarif":
            from app.reports.sarif_builder import build_sarif

            sarif = build_sarif(scan, target, findings)
            path = self.output_dir / f"report_{scan_id}.sarif.json"
            path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
            return str(path)

        if format == "pdf":
            from app.reports.pdf_builder import build_pdf_report

            events_result = await self.db.execute(
                select(ScanEvent)
                .where(ScanEvent.scan_id == scan_id)
                .order_by(ScanEvent.created_at)
            )
            scan_events = list(events_result.scalars().all())
            path = self.output_dir / f"report_{scan_id}.pdf"
            if executive_summary is None:
                executive_summary = await self._ai_executive_summary(ai_notes)
            return build_pdf_report(
                path,
                scan=scan,
                target=target,
                findings=findings,
                screenshots=screenshots,
                executive_summary=executive_summary,
                ai_notes=ai_notes,
                methodology_phases=scan.config.get("methodology_phases"),
                scan_events_count=len(scan_events),
                scan_events=scan_events,
            )

        if format == "json":
            content = self._to_json(scan, target, findings, screenshots, executive_summary, ai_notes)
            ext = "json"
        elif format == "md":
            content = Template(MARKDOWN_TEMPLATE).render(**context)
            ext = "md"
        else:
            content = Template(HTML_TEMPLATE).render(**context)
            ext = "html"

        path = self.output_dir / f"report_{scan_id}.{ext}"
        path.write_text(content, encoding="utf-8")
        return str(path)

    async def _load_ai_notes(self, scan_id: str) -> list:
        from app.storage.models import AINote

        result = await self.db.execute(
            select(AINote).where(AINote.scan_id == scan_id).order_by(AINote.created_at)
        )
        return list(result.scalars().all())

    async def _ai_executive_summary(self, ai_notes: list) -> str | None:
        for note in reversed(ai_notes):
            if note.agent_type == "reporting":
                return note.content
        for note in reversed(ai_notes):
            if note.agent_type in ("planner", "vulnerability", "retester"):
                return note.content[:4000]
        return None

    async def _load_data(self, scan_id: str):
        scan = (await self.db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one()
        target = (await self.db.execute(select(Target).where(Target.id == scan.target_id))).scalar_one()
        findings = (await self.db.execute(select(Finding).where(Finding.scan_id == scan_id))).scalars().all()
        screenshots = (await self.db.execute(select(Screenshot).where(Screenshot.scan_id == scan_id))).scalars().all()
        return scan, target, findings, screenshots

    def _to_json(self, scan, target, findings, screenshots, executive_summary, ai_notes=None) -> str:
        data = {
            "scan_id": scan.id,
            "target": {"domain": target.domain, "base_url": target.base_url},
            "status": scan.status.value,
            "executive_summary": executive_summary,
            "ai_notes": [
                {
                    "agent_type": n.agent_type,
                    "content": n.content,
                    "created_at": n.created_at.isoformat() if n.created_at else None,
                }
                for n in (ai_notes or [])
            ],
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "category": f.category,
                    "cvss_score": f.cvss_score,
                    "description": f.description,
                    "evidence": f.evidence,
                    "reproduction_steps": f.reproduction_steps,
                    "ai_analysis": f.ai_analysis,
                    "false_positive": f.false_positive,
                }
                for f in findings
            ],
            "screenshots": [{"path": s.file_path, "caption": s.caption} for s in screenshots],
        }
        return json.dumps(data, indent=2)
