"""Tests for duplicate finding grouping."""

from app.knowledge.finding_duplicates import duplicate_group_for_finding, group_findings, group_key


def test_group_key_normalizes_title():
    f1 = {"category": "sqli", "title": "SQLi on id=123"}
    f2 = {"category": "sqli", "title": "SQLi on id=456"}
    assert group_key(f1) == group_key(f2)


def test_group_findings_clusters_same_category():
    findings = [
        {"id": "1", "category": "xss", "title": "Reflected XSS", "severity": "high", "evidence": {"url": "https://a/x"}},
        {"id": "2", "category": "xss", "title": "Reflected XSS", "severity": "medium", "evidence": {"url": "https://a/y"}},
        {"id": "3", "category": "sqli", "title": "SQLi", "severity": "high", "evidence": {}},
    ]
    groups = group_findings(findings)
    assert len(groups) == 1
    assert groups[0]["count"] == 2
    assert "1" in groups[0]["finding_ids"]


def test_duplicate_group_for_finding():
    f1 = {"id": "a", "category": "cors", "title": "CORS misconfig", "evidence": {"url": "https://api/a"}}
    f2 = {"id": "b", "category": "cors", "title": "CORS misconfig", "evidence": {"url": "https://api/b"}}
    g = duplicate_group_for_finding(f1, [f1, f2])
    assert g is not None
    assert g["count"] == 2
    assert "b" in g["sibling_ids"]
