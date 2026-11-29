"""Tests for benchmark FP/FN validation against known portals."""

from app.knowledge.benchmark_validate import (
    build_scan_request_body,
    finding_matches_rule,
    get_portal,
    load_benchmark_catalog,
    summarize_suite,
    validate_portal_findings,
)


def _finding(**kwargs):
    base = {
        "title": "Test",
        "category": "sqli",
        "severity": "high",
        "description": "",
        "evidence": {"url": "http://testphp.vulnweb.com/artists.php?id=1"},
        "false_positive": False,
        "triage_status": "open",
    }
    base.update(kwargs)
    return base


def test_catalog_loads():
    catalog = load_benchmark_catalog()
    assert catalog.get("version") == 1
    assert len(catalog.get("portals", [])) >= 4


def test_finding_matches_category_rule():
    f = _finding(category="sqli")
    assert finding_matches_rule(f, {"category_in": ["sqli"]})
    assert not finding_matches_rule(f, {"category_in": ["xss"]})


def test_finding_matches_title_regex():
    f = _finding(title="Reflected XSS in search", category="xss")
    assert finding_matches_rule(f, {"title_regex": "xss"})


def test_finding_matches_evidence_attack_type():
    f = _finding(
        title="Stored XSS confirmed",
        category="xss",
        evidence={"attack_type": "stored_xss", "parameter": "mtxMessage"},
    )
    assert finding_matches_rule(f, {"evidence_attack_type_in": ["stored_xss"]})
    assert finding_matches_rule(f, {"evidence_regex": "mtxMessage"})
    assert not finding_matches_rule(f, {"evidence_attack_type_in": ["dom_xss"]})


def test_validate_vulnerable_portal_passes_when_signals_met():
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, "acunetix-testphp")
    assert portal is not None
    findings = [
        _finding(category="sqli", title="SQL injection"),
        _finding(category="xss", title="XSS reflected"),
        _finding(category="security-headers", title="Missing CSP"),
        _finding(category="path-discovery", title="admin path"),
        _finding(category="secrets", title="backup file"),
    ]
    result = validate_portal_findings(portal, findings)
    assert result["passed"]
    assert not result["false_negative_failed"]
    assert len(result["expected"]["missed"]) == 0


def test_validate_vulnerable_portal_fails_false_negative():
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, "acunetix-testphp")
    findings = [_finding(category="security-headers", title="Missing HSTS")]
    result = validate_portal_findings(portal, findings)
    assert not result["passed"]
    assert result["false_negative_failed"]
    assert len(result["expected"]["missed"]) >= 1


def test_validate_safe_portal_fails_false_positive():
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, "example-negative")
    findings = [_finding(category="sqli", title="SQL injection", severity="high")]
    result = validate_portal_findings(portal, findings)
    assert not result["passed"]
    assert result["false_positive_failed"]
    assert len(result["forbidden"]["violations"]) >= 1


def test_validate_safe_portal_passes_without_exploit_findings():
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, "example-negative")
    findings = [_finding(category="security-headers", title="Missing CSP", severity="low")]
    result = validate_portal_findings(portal, findings)
    assert result["passed"]


def test_build_scan_request_body_merges_overrides():
    catalog = load_benchmark_catalog()
    portal = get_portal(catalog, "example-negative")
    body = build_scan_request_body(catalog, portal)
    assert body["url"] == "https://example.com/"
    assert body["modules"]["fuzz"] is False
    assert body["modules"]["security"] is True


def test_summarize_suite():
    suite = summarize_suite(
        [
            {"passed": True, "skipped": False},
            {"passed": False, "skipped": False},
            {"passed": True, "skipped": True},
        ]
    )
    assert suite["total"] == 3
    assert suite["passed"] == 2
    assert suite["failed"] == 1
    assert suite["skipped"] == 1
    assert not suite["all_passed"]
