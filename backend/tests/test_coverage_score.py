"""Coverage honesty score from scan.config."""

from app.knowledge.coverage_score import build_coverage_report


def test_coverage_score_fullish():
    report = build_coverage_report(
        {
            "auth_roles": [{"name": "a"}, {"name": "b"}],
            "enable_browser": True,
            "enable_oob": True,
            "enable_nuclei": True,
            "enable_credential_brute": True,
            "safe_mode": False,
            "threat_types": ["xss", "idor"],
            "stored_xss_ran": True,
        }
    )
    assert report["score"] >= 90
    assert report["hints"]["idor_ready"] is True
    assert not any(g["id"] == "idor_ready" for g in report["gaps"])


def test_coverage_idor_gap_without_second_role():
    report = build_coverage_report(
        {
            "auth_roles": [{"name": "only"}],
            "threat_types": ["idor"],
            "logic_threats": ["idor"],
            "enable_browser": False,
            "safe_mode": True,
        }
    )
    assert any(g["id"] == "idor_ready" for g in report["gaps"])
    assert any(g["id"] == "browser_enabled" for g in report["gaps"])
    assert 0 <= report["score"] <= 100
