"""Unit tests for login hardening helpers (no live HTTP)."""

from app.scanners.login_hardening import (
    POPULAR_CREDENTIALS,
    SQLI_LOGIN_PROBES,
    _lockout_signal,
    _looks_success,
)


def test_popular_credentials_cover_defaults():
    pairs = set(POPULAR_CREDENTIALS)
    for u, p in (
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", "123456"),
        ("root", "root"),
        ("test", "test"),
        ("guest", "guest"),
        ("demo", "demo"),
    ):
        assert (u, p) in pairs


def test_sqli_login_probes_nonempty():
    assert len(SQLI_LOGIN_PROBES) >= 3
    assert any("OR" in p[1].upper() for p in SQLI_LOGIN_PROBES)


def test_lockout_signal_status_and_body():
    assert _lockout_signal(429, {}, "ok")
    assert _lockout_signal(423, {}, "ok")
    assert _lockout_signal(200, {"retry-after": "60"}, "wait")
    assert _lockout_signal(200, {}, "Too many attempts — try again later")
    assert not _lockout_signal(200, {}, "Invalid username or password")
    assert not _lockout_signal(200, {}, "Access blocked by WAF for this IP")


def test_looks_success_vs_fail():
    fail = "Invalid credentials"
    ok = "Welcome dashboard Logout"
    assert _looks_success(ok, 200, 200, len(fail))
    assert not _looks_success(fail, 200, 200, len(fail))
