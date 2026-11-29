"""Infra sandbox bridge tests."""

import pytest

from app.infra.bridge import _blocked, sandbox_exec


def test_blocked_commands():
    assert _blocked("rm -rf /") is not None
    assert _blocked(":(){ :|:& };:") is not None
    assert _blocked("nmap -sV 127.0.0.1") is None


@pytest.mark.asyncio
async def test_sandbox_disabled(monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("INFRA_SANDBOX_ENABLED", "false")
    get_settings.cache_clear()
    out = await sandbox_exec("echo hi")
    get_settings.cache_clear()
    assert out.get("exit_code") == -1
    assert "disabled" in (out.get("error") or "").lower()
