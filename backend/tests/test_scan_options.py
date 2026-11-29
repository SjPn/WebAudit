"""Scan options and config builder."""

from app.api.routers.scans import _build_scan_config
from app.api.schemas import ScanModulesConfig


def test_build_scan_config_splits_fuzz_and_logic():
    modules = ScanModulesConfig()
    cfg = _build_scan_config(modules, ["xss", "csrf", "cors", "nosql_injection"])
    assert "xss" in cfg["threat_types"]
    assert "nosql_injection" in cfg["threat_types"]
    assert "csrf" in cfg["logic_threats"]
    assert "cors" in cfg["logic_threats"]
    assert cfg["confirmed_only"] is False
    assert cfg["enable_security"] is True


def test_build_scan_config_credential_wordlist_modes():
    top = ScanModulesConfig(credential_brute=True, credential_wordlist="top500", safe_mode=False)
    assert _build_scan_config(top, [])["credential_wordlist_mode"] == "top500"
    assert _build_scan_config(top, [])["credential_full_wordlist"] is False

    full = ScanModulesConfig(credential_brute=True, credential_wordlist="full", safe_mode=False)
    assert _build_scan_config(full, [])["credential_wordlist_mode"] == "full"
    assert _build_scan_config(full, [])["credential_full_wordlist"] is True


def test_top500_spray_caps_total_pairs():
    from app.scanners.login_attacker import _build_spray_credentials

    users = [f"user{i}" for i in range(50)]
    pairs, meta = _build_spray_credentials(
        {"credential_wordlist_mode": "top500"},
        users,
        safe_mode=False,
    )
    assert meta["wordlist_mode"] == "top500"
    assert len(pairs) <= 500
    assert meta["pairs_built"] <= 500
