"""Coverage gap diagnostics for multi-role AuthZ / browser."""

from app.scanners.coverage_gaps import (
    coverage_browser_disabled,
    coverage_missing_second_role,
    coverage_roles_ready,
)


def test_missing_second_role_is_diagnostic():
    f = coverage_missing_second_role(idor_threat=True)
    assert f.diagnostic is True
    assert f.category == "coverage"
    assert f.evidence.get("gap") == "multi_role_authz"
    assert f.evidence.get("idor_threat_selected") is True


def test_browser_disabled_gap():
    f = coverage_browser_disabled()
    assert f.diagnostic is True
    assert f.evidence.get("gap") == "browser_dom_xss"


def test_roles_ready_info():
    f = coverage_roles_ready(2)
    assert f.evidence.get("role_count") == 2
    assert f.diagnostic is True
