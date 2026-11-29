from app.scanners.module_results import (
    dir_discovery_result,
    findings_summary,
    oob_result,
    recon_result,
    secrets_result,
)
from app.scanners.secrets import SecretFinding
from app.scanners.types import ScanFinding


def test_recon_result_summary():
    findings = [
        ScanFinding(
            title="Subdomains",
            category="recon",
            severity="info",
            description="",
            evidence={
                "attack_type": "subdomain_enum",
                "hosts": ["a.example.com", "b.example.com"],
            },
        ),
        ScanFinding(
            title="Tech",
            category="recon",
            severity="info",
            description="",
            evidence={"attack_type": "tech_fingerprint", "signals": ["Server: nginx"]},
        ),
    ]
    r = recon_result(findings, ["https://a.example.com/"], base_url="https://example.com", domain="example.com")
    assert r["kind"] == "recon"
    assert r["subdomains_count"] == 2
    assert "nginx" in r["technology"][0]


def test_dir_result_hits():
    findings = [
        ScanFinding(
            title="paths",
            category="path-discovery",
            severity="info",
            description="",
            evidence={
                "attack_type": "directory_discovery",
                "hits": [{"path": ".env", "status": 200, "url": "https://x/.env"}],
            },
        )
    ]
    r = dir_discovery_result(findings)
    assert r["kind"] == "dir_discovery"
    assert len(r["interesting_paths"]) == 1


def test_dir_result_preserves_probe_count_without_hits():
    result = dir_discovery_result([], paths_probed=120)
    assert result["paths_probed"] == 120
    assert result["findings_count"] == 0


def test_oob_diagnostics_are_not_reported_as_findings():
    result = oob_result([], diagnostics_count=1)
    assert result["findings_count"] == 0
    assert result["diagnostics_count"] == 1
    assert result["oob_available"] is False


def test_findings_summary_secret_finding_without_confirmed_attr():
    sf = SecretFinding(
        title="Sensitive path",
        url="https://x/.env",
        severity="critical",
        category="env-exposure",
        description="exposed",
        evidence={"path": "/.env"},
    )
    r = secrets_result([sf], paths_probed=100)
    assert r["findings_count"] == 1
    assert r["confirmed_count"] == 1


def test_findings_summary_legacy_object():
    class Legacy:
        title = "t"
        category = "c"
        severity = "info"
        evidence = {}

    r = findings_summary("secrets", [Legacy()])
    assert r["findings_count"] == 1
