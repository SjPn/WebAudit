"""Tests for finding confidence, diff, and PoC export."""

from app.knowledge.finding_confidence import confidence_for_finding
from app.knowledge.finding_followup_enrich import enrich_followup_sync
from app.knowledge.finding_poc import build_poc_markdown, format_burp_request
from app.knowledge.finding_response_diff import response_diff_from_evidence


def test_confidence_likely_fp_timing_sqli():
    finding = {"title": "Fuzz anomaly: sqli in id", "category": "sqli"}
    ev = {
        "confirmed": False,
        "payload": 'admin"/',
        "anomalies": [{"type": "timing_anomaly", "detail": "2167ms vs 140ms"}],
    }
    c = confidence_for_finding(finding, ev)
    assert c["level"] == "likely_fp"
    assert "timing" in c["reason"].lower() or "задерж" in c["reason"].lower()


def test_response_diff_from_baseline_diff():
    ev = {
        "baseline_diff": {
            "baseline": {"status": 200, "timing_ms": 140, "content_length": 1000},
            "payload_response": {"status": 200, "timing_ms": 2167, "content_length": 1005},
            "delta": {"timing_ms": 2027, "content_length": 5},
        }
    }
    d = response_diff_from_evidence(ev)
    assert d["delta"]["timing_ms"] == 2027


def test_enrich_followup_poc_markdown():
    finding = {
        "title": "Test",
        "category": "sqli",
        "severity": "high",
        "evidence": {"confirmed": False},
        "reproduction_steps": ["GET http://test"],
    }
    data = enrich_followup_sync(finding, {"concrete_steps": [], "summary": "x"})
    assert data["confidence"]["level"]
    assert "# PoC:" in data["poc_markdown"]


def test_burp_request_format():
    class Tx:
        request_method = "GET"
        request_url = "https://example.test/path?id=1"
        request_headers = {}
        request_body = None

    raw = format_burp_request(Tx())
    assert raw.startswith("GET /path?id=1 HTTP/1.1")
    assert "Host: example.test" in raw
