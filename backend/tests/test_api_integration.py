"""API integration tests."""

import pytest


@pytest.mark.asyncio
async def test_health(client):
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "healthy"


@pytest.mark.asyncio
async def test_authorization_banner(client):
    resp = await client.get("/api/v1/auth/banner")
    assert resp.status_code == 200
    assert "AUTHORIZED" in resp.json()["banner"]


@pytest.mark.asyncio
async def test_target_lifecycle(client):
    create = await client.post(
        "/api/v1/targets",
        json={"url": "https://example.com"},
    )
    assert create.status_code == 201
    target = create.json()
    assert target["authorized"] is True

    get_target = await client.get(f"/api/v1/targets/{target['id']}")
    assert get_target.json()["domain"] == "example.com"


@pytest.mark.asyncio
async def test_quick_scan(client):
    resp = await client.post(
        "/api/v1/scans/quick",
        json={
            "url": "https://example.com",
            "modules": {"crawl": True, "secrets": False, "fuzz": False, "browser": False, "safe_mode": True},
            "threat_types": ["xss"],
        },
    )
    assert resp.status_code == 201
    assert resp.json()["id"]
    assert resp.json()["config"]["enable_crawl"] is True


@pytest.mark.asyncio
async def test_scan_options(client):
    resp = await client.get("/api/v1/scans/options")
    assert resp.status_code == 200
    data = resp.json()
    assert "crawl" in data["modules"]
    assert "xss" in data["threat_types"]
