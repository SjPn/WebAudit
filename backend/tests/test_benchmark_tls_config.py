"""Benchmark request body includes per-portal TLS override."""

from app.knowledge.benchmark_validate import build_scan_request_body, load_benchmark_catalog


def test_build_scan_request_insecure_tls():
    catalog = load_benchmark_catalog()
    portal = next(p for p in catalog["portals"] if p["id"] == "altoro-testfire")
    body = build_scan_request_body(catalog, portal)
    assert body.get("config", {}).get("verify_tls") is False
