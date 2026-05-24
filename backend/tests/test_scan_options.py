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
