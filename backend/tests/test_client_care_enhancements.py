"""Tests for client-care enhancements (SLA, assignee, compare progress, webhook)."""

import pytest

from app.knowledge.finding_export import export_jira_markdown
from app.knowledge.finding_remediation import remediation_for_finding
from app.knowledge.scan_regression import compare_scans
from app.notifications.webhook import _caring_snippet


def test_remediation_sla_and_executive_with_business_context():
    f = {
        "title": "SQLi",
        "category": "sqli",
        "severity": "critical",
        "evidence": {},
    }
    ctx = {
        "business_context": "Платёжный шлюз",
        "environment": "production",
    }
    r = remediation_for_finding(f, target_context=ctx)
    assert "Платёжный шлюз" in r["priority_ru"]
    assert r["sla_ru"]
    assert "72" in r["sla_ru"]
    assert r["executive_summary_ru"]
    assert r["suggested_assignee"]


def test_jira_export_has_suggested_assignee():
    f = {
        "title": "Missing HSTS",
        "category": "security-headers",
        "severity": "low",
        "description": "test",
        "evidence": {"url": "https://example.com"},
    }
    md = export_jira_markdown(f, target_context={"environment": "production"})
    assert "Suggested assignee" in md


def test_compare_scans_closure_progress():
    baseline = [
        {
            "category": "xss",
            "title": "XSS",
            "severity": "high",
            "evidence": {"url": "https://a", "parameter": "q"},
            "triage_status": "open",
        },
        {
            "category": "sqli",
            "title": "SQLi",
            "severity": "critical",
            "evidence": {"url": "https://b", "parameter": "id"},
            "triage_status": "open",
        },
    ]
    current = [
        {
            "category": "sqli",
            "title": "SQLi",
            "severity": "critical",
            "evidence": {"url": "https://b", "parameter": "id"},
            "triage_status": "open",
        },
    ]
    diff = compare_scans(baseline, current)
    assert diff["closure_progress"]["fixed_count"] == 1
    assert diff["closure_progress"]["progress_pct"] == 50
    assert diff["resolved_findings"][0]["closure_status"] == "fixed"


def test_caring_webhook_snippet():
    f = {
        "title": "XSS",
        "category": "xss",
        "severity": "high",
        "evidence": {},
    }
    text = _caring_snippet(f, target_url="https://example.com")
    assert "Как помочь" in text or "Первый шаг" in text


@pytest.mark.asyncio
async def test_retest_finding_endpoint(client, db_session):
    from app.storage.models import Finding, FindingSeverity, Scan, ScanStatus, Target

    target = Target(domain="rt.example.com", base_url="https://rt.example.com", authorized=True)
    db_session.add(target)
    await db_session.flush()
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED, config={})
    db_session.add(scan)
    await db_session.flush()
    finding = Finding(
        scan_id=scan.id,
        title="Test",
        severity=FindingSeverity.MEDIUM,
        category="xss",
        description="d",
        evidence={"request_url": "https://rt.example.com/page?q=1"},
        reproduction_steps=[],
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    resp = await client.post(f"/api/v1/findings/{finding.id}/retest")
    assert resp.status_code == 200
    body = resp.json()
    assert body["target_id"] == target.id
