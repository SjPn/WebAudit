"""OOB SSRF/XXE entry-point catalog."""

from app.scanners.oob_scanner import (
    SSRF_PARAM_NAMES,
    XSS_PARAM_NAMES,
    XXE_PARAM_NAMES,
    _xxe_payload,
)


def test_ssrf_catalog_covers_common_names():
    for name in ("url", "redirect", "webhook", "callback", "proxy", "avatar", "next"):
        assert name in SSRF_PARAM_NAMES


def test_xss_and_xxe_sets():
    assert "q" in XSS_PARAM_NAMES
    assert "search" in XSS_PARAM_NAMES
    assert "xml" in XXE_PARAM_NAMES


def test_xxe_payload_embeds_oob():
    p = _xxe_payload("http://oob.example/xxe")
    assert "SYSTEM" in p
    assert "http://oob.example/xxe" in p
    assert "&xxe;" in p
