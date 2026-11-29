"""Concrete manual follow-up steps from finding evidence."""

from app.knowledge.finding_checklist import checklist_for_finding
from app.knowledge.manual_followup import concrete_followup_for_finding


def test_concrete_followup_timing_anomaly():
    finding = {
        "title": "Fuzz anomaly: sqli in id",
        "category": "sqli",
        "description": "Anomalies: ['timing_anomaly']",
        "evidence": {
            "url": "https://example.test/section/175-borba",
            "parameter": "id",
            "payload": 'admin"/',
            "anomalies": [
                {
                    "type": "timing_anomaly",
                    "severity": "high",
                    "detail": "Response time 2167ms vs baseline 140ms",
                }
            ],
            "timing_ms": 2167,
            "status": 200,
            "confirmed": False,
        },
        "reproduction_steps": [
            "GET https://example.test/section/175-borba",
            "Set parameter 'id' to: admin\"/",
        ],
    }
    steps = concrete_followup_for_finding(finding)
    assert len(steps) >= 5
    assert any("id" in s["inject_where"] for s in steps)
    assert any(s.get("payload") == 'admin"/' for s in steps)
    assert any("SLEEP" in (s.get("payload") or "") for s in steps)
    assert any("sqlmap" in (s.get("command") or "").lower() for s in steps)
    assert any("UNION" in (s.get("payload") or "") for s in steps)

    assert any(s.get("why") for s in steps)
    assert any(s.get("if_not_confirmed") for s in steps)

    out = checklist_for_finding(finding)
    assert out["concrete_steps"]
    assert out.get("context_note")
    assert "не подтвердила" in out["context_note"]
    assert "SQLi" in out["summary"] and "SLEEP" in out["summary"]
    assert out.get("methodology_summary")


def test_concrete_followup_xss():
    finding = {
        "title": "Fuzz anomaly: xss in q",
        "category": "xss",
        "description": "Anomalies: ['reflection']",
        "evidence": {
            "url": "https://example.test/search",
            "parameter": "q",
            "payload": "<script>alert(1)</script>",
            "anomalies": [{"type": "reflection", "detail": "payload in body"}],
            "confirmed": False,
        },
    }
    steps = concrete_followup_for_finding(finding)
    assert any("onerror" in (s.get("payload") or "") for s in steps)
    assert any("dalfox" in (s.get("command") or "").lower() for s in steps)


def test_concrete_followup_secrets_path():
    finding = {
        "title": "Sensitive path exposed: /.env",
        "category": "env-exposure",
        "description": "GET https://example.test/.env returned HTTP 200.",
        "evidence": {
            "url": "https://example.test/.env",
            "path": "/.env",
            "attack_type": "secrets_path",
            "status": 200,
        },
        "reproduction_steps": ["GET https://example.test/.env"],
    }
    steps = concrete_followup_for_finding(finding)
    assert steps
    assert any("grep" in (s.get("command") or "") for s in steps)
    assert any(".env.local" in (s.get("command") or "") for s in steps)


def test_concrete_followup_cors():
    finding = {
        "title": "CORS reflects arbitrary origin",
        "category": "cors",
        "description": "ACAO reflects evil origin with credentials",
        "evidence": {
            "url": "https://example.test/api/me",
            "acao": "https://evil.webaudit.local",
            "acac": "true",
            "test_origin": "https://evil.webaudit.local",
        },
    }
    steps = concrete_followup_for_finding(finding)
    assert any("Origin" in (s.get("command") or "") for s in steps)
    assert any("fetch" in (s.get("payload") or "") for s in steps)


def test_concrete_followup_jwt():
    finding = {
        "title": "JWT uses symmetric HMAC",
        "category": "jwt",
        "evidence": {"url": "https://example.test/", "alg": "hs256"},
    }
    steps = concrete_followup_for_finding(finding)
    assert any("jwt_tool" in (s.get("command") or "") for s in steps)
