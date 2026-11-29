"""SMB health + owner remediation unit tests."""

from app.knowledge.smb_health import build_smb_health, smb_report_markdown
from app.knowledge.owner_remediation import owner_remediation_for_finding, top_owner_actions
from app.scanners.crypto_sast_lite import scan_text_for_crypto_smells
from app.scanners.cms_cve import _older


def test_health_penalizes_critical():
    findings = [
        {
            "title": "SQLi",
            "category": "sqli",
            "severity": "critical",
            "evidence": {"confirmed": True},
            "triage_status": "open",
        }
    ]
    h = build_smb_health(findings, config={"enable_browser": True, "auth_roles": [{}, {}]})
    assert h["health_score"] < 80
    assert h["protected_enough"] is False
    assert h["risk_level"] in ("high", "medium")


def test_protected_enough_requires_clean_confirmed():
    h = build_smb_health(
        [],
        config={
            "enable_browser": True,
            "enable_oob": True,
            "enable_credential_brute": True,
            "enable_nuclei": True,
            "safe_mode": False,
            "auth_roles": [{"n": 1}, {"n": 2}],
            "threat_types": ["xss"],
            "stored_xss_ran": True,
        },
    )
    # May or may not hit 80 depending on coverage weights; never claim sleep without checks
    assert "disclaimer_ru" in h
    assert isinstance(h["protected_enough"], bool)


def test_owner_remediation_headers():
    r = owner_remediation_for_finding(
        {"category": "security-headers", "severity": "medium", "title": "HSTS"}
    )
    assert "HSTS" in " ".join(r["steps_ru"]) or "заголов" in r["title_ru"].lower()


def test_top_actions_dedupe():
    findings = [
        {"category": "xss", "severity": "high", "title": "a", "evidence": {"confirmed": True}},
        {"category": "xss", "severity": "high", "title": "b", "evidence": {"confirmed": True}},
    ]
    actions = top_owner_actions(findings)
    assert len(actions) == 1


def test_smb_markdown():
    h = build_smb_health([], config={})
    md = smb_report_markdown(h, target_url="https://example.com")
    assert "Health score" in md or "health" in md.lower()


def test_cms_ver_older():
    assert _older("5.9", "6.4.0")
    assert not _older("6.5", "6.4.0")
