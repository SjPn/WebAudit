"""Payload catalog tests."""

from app.payloads.catalog import PayloadCatalog, PayloadType
from app.payloads.patterns import SecretPatterns


def test_safe_mode_filters_dangerous_payloads():
    payloads = PayloadCatalog.get_payloads(PayloadType.SQLI, safe_mode=True)
    assert all(p.safe_mode_allowed for p in payloads)
    assert len(payloads) > 0


def test_all_types_safe_mode():
    types = PayloadCatalog.all_types(safe_mode=True)
    assert PayloadType.XSS in types


def test_secret_pattern_aws():
    content = "key=AKIAIOSFODNN7EXAMPLE"
    findings = SecretPatterns.scan_content(content)
    assert any(f["type"] == "AWS Access Key" for f in findings)


def test_sensitive_paths_not_empty():
    assert "/.env" in SecretPatterns.SENSITIVE_PATHS
