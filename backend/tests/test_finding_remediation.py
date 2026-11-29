"""Tests for client-care remediation bundles."""

import pytest

from app.knowledge.finding_remediation import remediation_for_finding, remediation_markdown


def test_remediation_sqli_has_fix_options():
    f = {
        "title": "SQLi on id",
        "category": "sqli",
        "severity": "high",
        "evidence": {"request_url": "https://app.example/search?q=1", "parameter": "q", "payload": "'"},
    }
    r = remediation_for_finding(f)
    assert r["caring_intro"]
    assert r["priority_ru"]
    assert len(r["fix_options"]) >= 1
    assert any("sqlmap" in " ".join(o.get("commands") or []) for o in r["fix_options"])
    assert r.get("next_steps_for_client")
    assert r.get("current_state_ru")
    assert any("склейка" in line.lower() or "SELECT" in line for line in (r.get("vulnerable_snippet") or []))
    assert any("Наблюдение" in line or "search" in line for line in (r.get("vulnerable_snippet") or []))


def test_remediation_markdown_includes_caring_tone():
    f = {"title": "XSS", "category": "xss", "severity": "medium", "evidence": {}}
    md = remediation_markdown(f)
    assert "Рекомендации по устранению" in md
    assert "не для" in md or "риск" in md
    assert "Как сейчас" in md
    assert "Антипаттерн" in md or "сырой вывод" in md


def test_remediation_default_from_guidance():
    f = {"title": "Unknown", "category": "custom-thing", "severity": "low", "evidence": {}}
    r = remediation_for_finding(f)
    assert r["fix_options"]


def test_remediation_lfi_has_traversal_commands():
    f = {
        "title": "Path traversal",
        "category": "lfi",
        "severity": "high",
        "evidence": {"request_url": "https://app.example/file?path=readme", "parameter": "path"},
    }
    r = remediation_for_finding(f)
    assert any("passwd" in " ".join(o.get("commands") or []) for o in r["fix_options"])
    assert any(o.get("owner_role") for o in r["fix_options"])


def test_remediation_graphql_introspection():
    f = {
        "title": "GraphQL introspection enabled",
        "category": "graphql_abuse",
        "severity": "medium",
        "evidence": {"request_url": "https://api.example.com/graphql"},
    }
    r = remediation_for_finding(f)
    assert any("introspection" in o.get("title", "").lower() for o in r["fix_options"])
    assert any(o.get("quick_win") for o in r["fix_options"])


def test_remediation_security_headers_hsts():
    f = {
        "title": "Missing HSTS header",
        "category": "security-headers",
        "severity": "low",
        "evidence": {"url": "https://example.com"},
    }
    r = remediation_for_finding(f)
    assert any("HSTS" in o.get("title", "") for o in r["fix_options"])


def test_remediation_cache_misconfiguration():
    f = {
        "title": "Potentially cacheable private endpoint",
        "category": "cache-misconfiguration",
        "severity": "medium",
        "evidence": {"url": "https://app.example/account"},
    }
    r = remediation_for_finding(f)
    assert any("Cache-Control" in " ".join(o.get("commands") or []) for o in r["fix_options"])


@pytest.mark.asyncio
async def test_remediation_api_endpoint(client, db_session):
    from app.storage.models import Finding, FindingSeverity, Scan, ScanStatus, Target

    target = Target(domain="rem.example.com", base_url="https://rem.example.com", authorized=True)
    db_session.add(target)
    await db_session.flush()
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED, config={})
    db_session.add(scan)
    await db_session.flush()
    finding = Finding(
        scan_id=scan.id,
        title="Missing CSP",
        severity=FindingSeverity.LOW,
        category="security-headers",
        description="test",
        evidence={"url": "https://rem.example.com"},
        reproduction_steps=[],
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    resp = await client.get(f"/api/v1/findings/{finding.id}/remediation")
    assert resp.status_code == 200
    body = resp.json()
    assert body["caring_intro"]
    assert len(body["fix_options"]) >= 1
    assert body.get("next_steps_for_client")
