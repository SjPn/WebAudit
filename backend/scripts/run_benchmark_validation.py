"""Live benchmark validation against running WEBAUDIT API."""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

_BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from app.knowledge.benchmark_validate import (
    build_scan_request_body,
    get_portal,
    load_benchmark_catalog,
    summarize_suite,
    validate_portal_findings,
)
from typing import Any

DEFAULT_BASE = "http://127.0.0.1:8000/api/v1"
TERMINAL_STATUSES = frozenset({"completed", "stopped", "error"})
# During fuzz, API can be slow; short poll timeouts cause false script failures.
POLL_API_TIMEOUT_SEC = 120.0


def api_request(
    base: str,
    method: str,
    path: str,
    body: dict | None = None,
    timeout: float = 30.0,
) -> tuple[int, Any]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, raw


def poll_scan(base: str, scan_id: str, timeout_sec: int, poll_interval: float) -> dict[str, Any]:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        code, scan = api_request(
            base, "GET", f"/scans/{scan_id}", timeout=POLL_API_TIMEOUT_SEC
        )
        if code != 200 or not isinstance(scan, dict):
            raise RuntimeError(f"Failed to poll scan {scan_id}: HTTP {code} {scan}")
        status = str(scan.get("status") or "")
        progress = scan.get("progress_percent")
        phase = scan.get("current_phase")
        print(f"  scan {scan_id}: status={status} progress={progress}% phase={phase}")
        if status in TERMINAL_STATUSES:
            return scan
        time.sleep(poll_interval)
    raise TimeoutError(f"Scan {scan_id} did not finish within {timeout_sec}s")


def findings_to_dicts(findings: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in findings:
        if isinstance(f, dict):
            out.append(f)
    return out


def run_portal(
    base: str,
    catalog: dict[str, Any],
    portal: dict[str, Any],
    timeout_sec: int,
    poll_interval: float,
    skip_optional_fail: bool,
) -> dict[str, Any]:
    portal_id = portal.get("id")
    print(f"\n=== Portal: {portal.get('name')} ({portal_id}) ===")
    print(f"URL: {portal.get('url')}")

    if portal.get("optional"):
        print("  (optional portal — failure will not fail suite if --skip-optional)")

    body = build_scan_request_body(catalog, portal)
    code, scan = api_request(base, "POST", "/scans/quick", body, timeout=60.0)
    if code != 201 or not isinstance(scan, dict):
        result = {
            "portal_id": portal_id,
            "passed": False,
            "skipped": False,
            "error": f"quick scan failed: HTTP {code}",
            "detail": scan,
        }
        if portal.get("optional") and skip_optional_fail:
            result["skipped"] = True
            result["passed"] = True
        return result

    scan_id = scan["id"]
    print(f"  started scan_id={scan_id}")

    try:
        final_scan = poll_scan(base, scan_id, timeout_sec, poll_interval)
    except (TimeoutError, RuntimeError) as e:
        code, findings_raw = api_request(
            base, "GET", f"/scans/{scan_id}/findings", timeout=POLL_API_TIMEOUT_SEC
        )
        findings = findings_to_dicts(findings_raw if isinstance(findings_raw, list) else [])
        if findings:
            validation = validate_portal_findings(portal, findings)
            validation["scan_id"] = scan_id
            validation["scan_status"] = "running"
            validation["partial_timeout"] = True
            validation["timeout_note"] = str(e)
            print(f"  result (partial after timeout): passed={validation['passed']}")
            return validation
        result = {
            "portal_id": portal_id,
            "scan_id": scan_id,
            "passed": False,
            "skipped": False,
            "error": str(e),
        }
        if portal.get("optional") and skip_optional_fail:
            result["skipped"] = True
            result["passed"] = True
        return result

    status = str(final_scan.get("status") or "")
    if status == "error":
        result = {
            "portal_id": portal_id,
            "scan_id": scan_id,
            "passed": False,
            "skipped": False,
            "error": final_scan.get("error_message") or "scan ended with error",
            "scan_status": status,
        }
        if portal.get("optional") and skip_optional_fail:
            result["skipped"] = True
            result["passed"] = True
        return result

    code, findings_raw = api_request(
        base, "GET", f"/scans/{scan_id}/findings", timeout=POLL_API_TIMEOUT_SEC
    )
    if code != 200:
        return {
            "portal_id": portal_id,
            "scan_id": scan_id,
            "passed": False,
            "error": f"findings fetch failed: HTTP {code}",
        }

    findings = findings_to_dicts(findings_raw if isinstance(findings_raw, list) else [])
    validation = validate_portal_findings(portal, findings)
    validation["scan_id"] = scan_id
    validation["scan_status"] = status

    if not validation["passed"] and portal.get("optional") and skip_optional_fail:
        validation["skipped"] = True
        validation["passed"] = True
        validation["optional_skip_note"] = "Optional portal — marked skipped on failure"
    else:
        validation["skipped"] = False

    print(f"  result: passed={validation['passed']} summary={validation['summary']}")
    if validation.get("expected", {}).get("missed"):
        print("  MISSED (false negative risk):")
        for m in validation["expected"]["missed"]:
            print(f"    - {m.get('id')}: {m.get('description')}")
    if validation.get("forbidden", {}).get("violations"):
        print("  VIOLATIONS (false positive risk):")
        for v in validation["forbidden"]["violations"]:
            print(f"    - {v.get('id')}: {v.get('description')}")

    return validation


def validate_existing_scan(base: str, portal_id: str, scan_id: str, catalog_path: Path | None) -> dict[str, Any]:
    catalog = load_benchmark_catalog(catalog_path)
    portal = get_portal(catalog, portal_id)
    if not portal:
        raise ValueError(f"Unknown portal_id: {portal_id}")

    code, findings_raw = api_request(
        base, "GET", f"/scans/{scan_id}/findings", timeout=POLL_API_TIMEOUT_SEC
    )
    if code != 200:
        raise RuntimeError(f"findings fetch failed: HTTP {code}")

    findings = findings_to_dicts(findings_raw if isinstance(findings_raw, list) else [])
    validation = validate_portal_findings(portal, findings)
    validation["scan_id"] = scan_id
    return validation


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run WEBAUDIT benchmark validation (FP/FN checks)")
    parser.add_argument("--base", default=DEFAULT_BASE, help="API base URL")
    parser.add_argument("--catalog", type=Path, default=None, help="Path to vulnerable_portals.json")
    parser.add_argument("--portal", action="append", dest="portals", help="Portal id(s) to run")
    parser.add_argument("--all", action="store_true", help="Run all non-optional portals")
    parser.add_argument("--include-optional", action="store_true", help="Include optional portals in --all")
    parser.add_argument(
        "--skip-optional",
        action="store_true",
        default=True,
        help="Do not fail suite when optional portals fail (default: true)",
    )
    parser.add_argument("--no-skip-optional", action="store_false", dest="skip_optional")
    parser.add_argument("--timeout", type=int, default=1800, help="Per-scan timeout seconds")
    parser.add_argument("--poll", type=float, default=5.0, help="Poll interval seconds")
    parser.add_argument("--list", action="store_true", help="List portals and exit")
    parser.add_argument(
        "--validate-scan",
        nargs=2,
        metavar=("PORTAL_ID", "SCAN_ID"),
        help="Validate existing scan without starting a new one",
    )
    parser.add_argument("--report", type=Path, default=None, help="Write JSON report to file")
    args = parser.parse_args(argv)

    catalog = load_benchmark_catalog(args.catalog)

    if args.list:
        for p in catalog.get("portals", []):
            opt = "optional" if p.get("optional") else "required"
            print(f"{p.get('id')}: {p.get('name')} [{p.get('kind')}, {opt}] — {p.get('url')}")
        return 0

    if args.validate_scan:
        portal_id, scan_id = args.validate_scan
        validation = validate_existing_scan(args.base, portal_id, scan_id, args.catalog)
        print(json.dumps(validation, indent=2, ensure_ascii=False))
        return 0 if validation.get("passed") else 1

    portal_ids = args.portals or []
    if args.all:
        for p in catalog.get("portals", []):
            if p.get("optional") and not args.include_optional:
                continue
            portal_ids.append(p["id"])
    elif not portal_ids:
        parser.error("Specify --portal ID, --all, --list, or --validate-scan")

    code, health = api_request(args.base, "GET", "/health")
    if code != 200:
        print(f"API health check failed: HTTP {code}")
        return 1

    results: list[dict[str, Any]] = []
    for pid in portal_ids:
        portal = get_portal(catalog, pid)
        if not portal:
            print(f"Unknown portal: {pid}")
            return 1
        results.append(
            run_portal(
                args.base,
                catalog,
                portal,
                timeout_sec=args.timeout,
                poll_interval=args.poll,
                skip_optional_fail=args.skip_optional,
            )
        )

    suite = summarize_suite(results)
    print("\n=== SUITE SUMMARY ===")
    print(
        f"total={suite['total']} passed={suite['passed']} failed={suite['failed']} skipped={suite['skipped']}"
    )

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with args.report.open("w", encoding="utf-8") as f:
            json.dump(suite, f, indent=2, ensure_ascii=False)
        print(f"Report written: {args.report}")

    return 0 if suite.get("all_passed") else 1


if __name__ == "__main__":
    sys.exit(main())
