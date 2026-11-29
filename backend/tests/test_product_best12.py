"""Unit tests for best-product 12-point additive layer."""

from app.api.postman_import import parse_postman_collection
from app.knowledge.agentic_loop import build_agentic_retest_options, plan_followups
from app.knowledge.asm_monitor import health_diff
from app.knowledge.compliance_packs import build_compliance_status
from app.knowledge.coverage_map import build_coverage_map
from app.knowledge.fix_recipes import recipes_for_findings
from app.knowledge.sarif_export import findings_to_sarif, sarif_gate_failed
from app.knowledge.smb_health import build_smb_health
from app.scanners.session_keepalive import filter_logout_urls, is_logout_url


def test_proof_first_in_health():
    findings = [
        {
            "title": "XSS",
            "category": "xss",
            "severity": "high",
            "url": "https://ex/a",
            "evidence": {"confirmed": True, "payload": "<script>"},
            "reproduction_steps": ["open url"],
        }
    ]
    h = build_smb_health(findings, confirmed_only_report=True)
    assert h["proof_first"] is True
    assert h["proofs"]
    assert "<script>" in h["proofs"][0]["proof_excerpt"]


def test_logout_filter():
    assert is_logout_url("https://ex.com/logout")
    assert is_logout_url("https://ex.com/wp-login.php?action=logout")
    assert not is_logout_url("https://ex.com/login")
    assert filter_logout_urls(["https://a/logout", "https://a/home"]) == ["https://a/home"]


def test_coverage_map():
    m = build_coverage_map(
        endpoints=[
            {"url": "https://ex/api/v1/users", "method": "GET", "forms": [], "source": "openapi"},
            {"url": "https://ex/form", "method": "POST", "forms": [{"action": "/x"}], "source": "crawl"},
        ],
        config={"crawl_seed_urls": ["https://ex/api/v1/users"]},
        findings=[{"category": "sqli", "evidence": {"attack_type": "sqli_time"}}],
    )
    assert m["urls_reached"] == 2
    assert m["forms_found"] == 1
    assert m["api_like_endpoints"] >= 1
    assert m["seeds_reached"] == 1


def test_postman_import():
    coll = {
        "item": [
            {
                "name": "list",
                "request": {
                    "method": "GET",
                    "url": "https://api.example.com/v1/items",
                },
            },
            {
                "name": "folder",
                "item": [
                    {
                        "name": "create",
                        "request": {
                            "method": "POST",
                            "url": {"raw": "https://api.example.com/v1/items"},
                            "body": {"mode": "raw", "raw": "{}"},
                        },
                    }
                ],
            },
        ]
    }
    p = parse_postman_collection(coll)
    assert p["count"] == 2
    assert len(p["crawl_seed_urls"]) >= 1


def test_asm_health_diff():
    d = health_diff({"health_score": 90, "by_severity": {"critical": 0}}, {"health_score": 70, "by_severity": {"critical": 1}})
    assert d["regressed"] is True
    assert d["delta"] == -20


def test_sarif_gate():
    findings = [
        {
            "title": "SQLi",
            "category": "sqli",
            "severity": "critical",
            "url": "https://ex",
            "evidence": {"confirmed": True},
        }
    ]
    sarif = findings_to_sarif(findings, confirmed_only=True)
    assert sarif["version"] == "2.1.0"
    assert sarif_gate_failed(sarif) is True
    empty = findings_to_sarif([], confirmed_only=True)
    assert sarif_gate_failed(empty) is False


def test_compliance_and_agentic():
    findings = [
        {
            "title": "SQLi",
            "category": "sqli",
            "severity": "high",
            "id": "1",
            "url": "https://ex",
            "evidence": {},
        }
    ]
    c = build_compliance_status(findings)
    assert any(x["status"] == "fail" for x in c["owasp_top10"])
    plans = plan_followups(findings)
    assert plans and plans[0]["suggested_retest"]
    opts = build_agentic_retest_options(findings[0])
    assert "sqli" in opts["threats"]


def test_fix_recipes():
    r = recipes_for_findings(
        [{"category": "security-headers", "title": "HSTS"}, {"category": "cms-cve", "title": "WP"}]
    )
    assert len(r) >= 2
    assert any(x["id"] == "enable_hsts_headers" for x in r)


def test_malware_ioc_loader():
    from app.scanners.malware_blacklist import _ioc_rules

    rules = _ioc_rules()
    assert any(r.get("id") == "webshell_c99" for r in rules)
