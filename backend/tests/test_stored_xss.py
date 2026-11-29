"""Stored XSS helpers and marker persistence logic."""

from app.scanners.stored_xss import (
    STORE_PARAM_HINTS,
    _marker,
    _param_is_store_candidate,
    _payloads,
    _view_urls,
)


def test_marker_unique_prefix():
    m = _marker()
    assert m.startswith("WA")
    assert len(m) <= 10  # fits DVWA guestbook name maxlength


def test_payloads_embed_marker():
    m = "WA12345"
    for payload, _label in _payloads(m):
        assert m in payload


def test_pick_store_field_prefers_message():
    from app.scanners.stored_xss import _pick_store_field

    assert _pick_store_field(["txtName", "mtxMessage", "btnSign"]) == "mtxMessage"


def test_skip_auth_urls_and_username():
    from app.scanners.stored_xss import _is_auth_or_destructive_url, _param_is_store_candidate

    assert _is_auth_or_destructive_url("http://localhost:8081/login.php")
    assert _is_auth_or_destructive_url("http://localhost:8081/vulnerabilities/brute/")
    assert not _is_auth_or_destructive_url("http://localhost:8081/vulnerabilities/xss_s/")
    assert not _param_is_store_candidate("username")
    assert _param_is_store_candidate("mtxMessage")


def test_store_param_candidates():
    assert _param_is_store_candidate("comment")
    assert _param_is_store_candidate("message")
    assert not _param_is_store_candidate("password")
    assert not _param_is_store_candidate("csrf_token")
    assert any(h in STORE_PARAM_HINTS for h in ("comment", "guestbook", "feedback"))


def test_view_urls_dedup():
    class Ep:
        def __init__(self, url: str):
            self.url = url

    urls = _view_urls(
        "https://ex.com",
        [Ep("https://ex.com/guestbook"), Ep("https://ex.com/guestbook?x=1")],
        "https://ex.com/post",
    )
    assert "https://ex.com/guestbook" in urls
    assert urls.count("https://ex.com/guestbook") == 1
