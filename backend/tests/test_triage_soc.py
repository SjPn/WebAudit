"""Tests for triage, SOC, scan regression, export."""

from app.knowledge.attack_chain import suggest_attack_chains
from app.knowledge.finding_export import export_jira_markdown, export_siem_json
from app.knowledge.finding_observables import extract_observables
from app.knowledge.scan_regression import compare_scans
from app.knowledge.soc_playbooks import soc_playbook_for_finding


def test_triage_confidence_confirmed():
    from app.knowledge.finding_confidence import confidence_for_finding

    c = confidence_for_finding({"triage_status": "confirmed"}, {})
    assert c["level"] == "confirmed"


def test_scan_compare_new_and_resolved():
    base = [{"category": "sqli", "title": "A", "evidence": {"url": "http://x/a"}, "severity": "high", "triage_status": "open"}]
    cur = [{"category": "xss", "title": "B", "evidence": {"url": "http://x/b"}, "severity": "medium", "triage_status": "open"}]
    diff = compare_scans(base, cur)
    assert len(diff["new_findings"]) == 1
    assert len(diff["resolved_findings"]) == 1


def test_observables_extract_url():
    obs = extract_observables(
        {
            "id": "f1",
            "category": "sqli",
            "severity": "high",
            "evidence": {"request_url": "http://example.com/?id=1", "parameter": "id", "payload": "'"},
        },
        scan_id="s1",
    )
    types = {o["type"] for o in obs["observables"]}
    assert "url" in types
    assert "http.parameter" in types


def test_soc_playbook_sqli():
    pb = soc_playbook_for_finding({"category": "sqli", "evidence": {}})
    assert len(pb["steps"]) >= 1
    assert pb["d3fend"]


def test_attack_chain_suggestion():
    findings = [
        {"id": "1", "category": "sqli", "title": "SQLi", "severity": "high"},
        {"id": "2", "category": "database-exposure", "title": "phpMyAdmin", "severity": "critical"},
    ]
    chains = suggest_attack_chains(findings)
    assert any("sqli" in c["narrative"] for c in chains)


def test_export_jira_contains_title():
    md = export_jira_markdown({"title": "Test", "severity": "high", "category": "sqli", "description": "d"})
    assert "Test" in md
    assert "SQLi" not in md or "sqli" in md


def test_siem_json_confidence():
    j = export_siem_json(
        {
            "title": "T",
            "severity": "high",
            "category": "sqli",
            "triage_status": "open",
            "evidence": {"anomalies": [{"type": "timing_anomaly"}]},
        },
        scan_id="s",
    )
    assert j["confidence_level"] in ("confirmed", "unconfirmed", "likely_fp")
    assert j["source"] == "webaudit"
