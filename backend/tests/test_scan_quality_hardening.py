"""Regression tests for scan quality hardening (dedup, PII, auth-bypass, SQLi verify)."""

from app.security.dedup import finding_fingerprint
from app.scanners.sensitive_data import _luhn_ok
from app.scanners.auth_bypass import _looks_like_homepage
from app.knowledge.finding_export import export_groups_jira


def test_fingerprint_collapses_sqli_across_urls():
    fp1 = finding_fingerprint(
        category="sqli",
        title="SQL injection confirmed (x) in st",
        evidence={"url": "https://a/page1", "parameter": "st", "probe": "wordlist"},
    )
    fp2 = finding_fingerprint(
        category="sqli",
        title="SQL injection confirmed (x) in st",
        evidence={"url": "https://a/page2", "parameter": "st", "probe": "wordlist"},
    )
    assert fp1 == fp2


def test_fingerprint_sensitive_data_collapses():
    fp1 = finding_fingerprint(
        category="sensitive-data",
        title="Sensitive data pattern: email",
        evidence={"url": "https://a/1", "pattern_name": "email"},
    )
    fp2 = finding_fingerprint(
        category="sensitive-data",
        title="Sensitive data pattern: email",
        evidence={"url": "https://a/2", "pattern_name": "email"},
    )
    assert fp1 == fp2


def test_luhn_rejects_random_digits():
    assert not _luhn_ok("1234567890123456")
    # Visa test number
    assert _luhn_ok("4111111111111111")


def test_homepage_similarity():
    body = "<html>" + ("x" * 2000) + "</html>"
    assert _looks_like_homepage(body, body)
    assert not _looks_like_homepage(body, "<html>totally different admin dashboard users list</html>")


def test_export_groups_jira_one_ticket_per_group():
    findings = [
        {
            "id": "1",
            "title": "Sensitive data pattern: email",
            "category": "sensitive-data",
            "severity": "low",
            "description": "d",
            "evidence": {"url": "https://a/1", "pattern_name": "email"},
        },
        {
            "id": "2",
            "title": "Sensitive data pattern: email",
            "category": "sensitive-data",
            "severity": "low",
            "description": "d",
            "evidence": {"url": "https://a/2", "pattern_name": "email"},
        },
    ]
    md = export_groups_jira(findings)
    assert "×2" in md or "x2" in md.lower() or "2 URL" in md or "Affected URLs" in md
