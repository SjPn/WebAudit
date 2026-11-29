"""Integration tests for triage, SOC, scan compare API."""

import pytest


@pytest.mark.asyncio
async def test_target_scope_fields(client):
    create = await client.post("/api/v1/targets", json={"url": "https://scope-test.example.com"})
    assert create.status_code == 201
    tid = create.json()["id"]
    patch = await client.patch(
        f"/api/v1/targets/{tid}",
        json={
            "client_name": "Test Client",
            "environment": "staging",
            "scope_notes": "Only /api",
            "roe_restrictions": "no sqlmap",
        },
    )
    assert patch.status_code == 200
    body = patch.json()
    assert body["client_name"] == "Test Client"
    assert body["environment"] == "staging"
    assert body["roe_restrictions"] == "no sqlmap"


@pytest.mark.asyncio
async def test_finding_triage_and_export(client, db_session):
    from app.storage.models import Finding, FindingSeverity, Scan, ScanStatus, Target

    target = Target(domain="triage.example.com", base_url="https://triage.example.com", authorized=True)
    db_session.add(target)
    await db_session.flush()
    scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED, config={})
    db_session.add(scan)
    await db_session.flush()
    finding = Finding(
        scan_id=scan.id,
        title="SQLi test",
        severity=FindingSeverity.HIGH,
        category="sqli",
        description="test",
        evidence={"request_url": "https://triage.example.com/?id=1", "parameter": "id"},
        reproduction_steps=[],
    )
    db_session.add(finding)
    await db_session.commit()
    await db_session.refresh(finding)

    fid = finding.id

    patch = await client.patch(
        f"/api/v1/findings/{fid}",
        json={"triage_status": "confirmed", "triage_comment": "verified manually"},
    )
    assert patch.status_code == 200
    assert patch.json()["triage_status"] == "confirmed"
    assert patch.json()["triage_comment"] == "verified manually"

    soc = await client.get(f"/api/v1/findings/{fid}/soc")
    assert soc.status_code == 200
    soc_body = soc.json()
    assert soc_body["confidence"]["level"] == "confirmed"
    assert "soc_playbook" in soc_body
    assert "observables" in soc_body

    obs = await client.get(f"/api/v1/findings/{fid}/export?format=observables")
    assert obs.status_code == 200
    assert any(o["type"] == "url" for o in obs.json()["observables"])

    siem = await client.get(f"/api/v1/findings/{fid}/export?format=siem")
    assert siem.status_code == 200
    assert siem.json()[0]["source"] == "webaudit"

    jira = await client.get(f"/api/v1/findings/{fid}/export?format=jira")
    assert jira.status_code == 200
    assert "SQLi test" in jira.text

    followup_soc = await client.get(f"/api/v1/findings/{fid}/manual-followup?mode=soc")
    assert followup_soc.status_code == 200

    dup = await client.get(f"/api/v1/findings/{fid}/duplicate-group")
    assert dup.status_code == 200


@pytest.mark.asyncio
async def test_scan_compare_and_report_markdown(client, db_session):
    from app.storage.models import Finding, FindingSeverity, Scan, ScanStatus, Target

    target = Target(domain="cmp.example.com", base_url="https://cmp.example.com", authorized=True)
    db_session.add(target)
    await db_session.flush()
    base_scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED, config={})
    cur_scan = Scan(target_id=target.id, status=ScanStatus.COMPLETED, config={})
    db_session.add_all([base_scan, cur_scan])
    await db_session.flush()

    db_session.add(
        Finding(
            scan_id=base_scan.id,
            title="Old issue",
            severity=FindingSeverity.HIGH,
            category="sqli",
            description="d",
            evidence={"url": "https://cmp.example.com/a"},
            reproduction_steps=[],
            triage_status="false_positive",
        )
    )
    db_session.add(
        Finding(
            scan_id=cur_scan.id,
            title="New issue",
            severity=FindingSeverity.MEDIUM,
            category="xss",
            description="d",
            evidence={"url": "https://cmp.example.com/b"},
            reproduction_steps=[],
        )
    )
    await db_session.commit()

    cmp_resp = await client.get(f"/api/v1/scans/{cur_scan.id}/compare?baseline={base_scan.id}")
    assert cmp_resp.status_code == 200
    data = cmp_resp.json()
    assert data["baseline_scan_id"] == base_scan.id
    assert len(data["new_findings"]) >= 1
    assert len(data["resolved_findings"]) >= 1

    chains = await client.get(f"/api/v1/scans/{cur_scan.id}/attack-chains")
    assert chains.status_code == 200

    md = await client.get(f"/api/v1/scans/{cur_scan.id}/report-markdown")
    assert md.status_code == 200
    assert "Executive Summary" in md.json()["executive"]

    csv_resp = await client.get(f"/api/v1/scans/{cur_scan.id}/findings/export.csv")
    assert csv_resp.status_code == 200
    assert "New issue" in csv_resp.text


@pytest.mark.asyncio
async def test_retest_scan_config(client, db_session):
    from app.storage.models import Finding, FindingSeverity, Scan, ScanStatus, Target

    target = Target(domain="retest.example.com", base_url="https://retest.example.com", authorized=True)
    db_session.add(target)
    await db_session.flush()
    prev = Scan(target_id=target.id, status=ScanStatus.COMPLETED, config={})
    db_session.add(prev)
    await db_session.flush()
    db_session.add(
        Finding(
            scan_id=prev.id,
            title="F",
            severity=FindingSeverity.LOW,
            category="xss",
            description="d",
            evidence={"request_url": "https://retest.example.com/page"},
            reproduction_steps=[],
        )
    )
    await db_session.commit()

    create = await client.post(
        "/api/v1/scans",
        json={"target_id": target.id, "config": {"retest_from_scan_id": prev.id, "enable_crawl": True}},
    )
    assert create.status_code == 201
    cfg = create.json()["config"]
    assert cfg.get("retest_mode") is True
    assert "https://retest.example.com/page" in cfg.get("retest_urls", [])
