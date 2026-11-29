"""Scan readiness / client-assurance gate."""

from app.knowledge.scan_readiness import evaluate_readiness
from app.knowledge.coverage_score import assurance_stamp, build_coverage_report
from app.knowledge.report_templates import executive_summary


def test_idor_without_roles_blocks():
    r = evaluate_readiness(
        modules={"browser": True, "safe_mode": True, "active": True},
        threat_types=["xss", "idor", "sqli"],
        auth_roles=[],
        assurance_mode=True,
    )
    assert r["verdict"] == "blocked"
    assert any(b["id"] == "need_second_role" for b in r["blockers"])
    assert r["client_sleep_ok"] is False
    assert r["deep_audit_ready"] is False


def test_assurance_ready_with_two_roles_and_browser():
    r = evaluate_readiness(
        modules={
            "browser": True,
            "safe_mode": True,
            "active": True,
            "credential_brute": True,
            "oob": True,
        },
        threat_types=["xss", "idor", "sqli"],
        auth_roles=[{"name": "a"}, {"name": "b"}],
        assurance_mode=True,
    )
    assert r["verdict"] == "ready_for_deep_audit"
    assert r["deep_audit_ready"] is True
    assert r["client_sleep_ok"] is False  # never true from readiness alone


def test_executive_mentions_coverage_gaps():
    cov = build_coverage_report({"enable_browser": False, "threat_types": ["xss"], "safe_mode": True})
    md = executive_summary([], target_url="https://x", coverage=cov)
    assert "покрытие" in md.lower() or "Coverage" in md
    assert "безопасно" in md.lower() or "неполное" in md.lower() or "DAST" in md


def test_assurance_stamp_never_clean_bill():
    stamp = assurance_stamp({"score": 100, "gaps": []})
    assert stamp["clean_bill_of_health"] is False
