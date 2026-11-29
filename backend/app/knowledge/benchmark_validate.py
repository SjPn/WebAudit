"""Validate scan findings against known vulnerable/safe benchmark portals (FP/FN checks)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def default_catalog_path() -> Path:
    here = Path(__file__).resolve()
    repo_root = here.parent.parent.parent.parent
    return repo_root / "data" / "benchmarks" / "vulnerable_portals.json"


def load_benchmark_catalog(path: Path | None = None) -> dict[str, Any]:
    catalog_path = path or default_catalog_path()
    with catalog_path.open(encoding="utf-8-sig") as f:
        data = json.load(f)
    if "portals" not in data:
        raise ValueError(f"Invalid benchmark catalog: {catalog_path}")
    return data


def get_portal(catalog: dict[str, Any], portal_id: str) -> dict[str, Any] | None:
    for portal in catalog.get("portals", []):
        if portal.get("id") == portal_id:
            return portal
    return None


def _severity_at_least(severity: str, minimum: str) -> bool:
    s = (severity or "info").lower()
    m = minimum.lower()
    try:
        return _SEVERITY_ORDER.index(s) >= _SEVERITY_ORDER.index(m)
    except ValueError:
        return False


def _finding_url(finding: dict[str, Any]) -> str:
    ev = finding.get("evidence") or {}
    return str(ev.get("url") or ev.get("request_url") or "")


def finding_matches_rule(finding: dict[str, Any], rule: dict[str, Any]) -> bool:
    """Return True if a single finding satisfies all conditions in rule."""
    category = str(finding.get("category") or "").lower()
    title = str(finding.get("title") or "").lower()
    severity = str(finding.get("severity") or "info").lower()
    url = _finding_url(finding).lower()
    description = str(finding.get("description") or "").lower()
    ev = finding.get("evidence") or {}
    attack = str(ev.get("attack_type") or "").lower()
    evidence_blob = " ".join(str(v) for v in ev.values() if v is not None).lower()

    if rule.get("category_in"):
        allowed = {c.lower() for c in rule["category_in"]}
        if category not in allowed:
            return False

    if rule.get("category_regex"):
        if not re.search(rule["category_regex"], category, re.I):
            return False

    if rule.get("title_regex"):
        if not re.search(rule["title_regex"], title, re.I):
            return False

    if rule.get("description_regex"):
        if not re.search(rule["description_regex"], description, re.I):
            return False

    if rule.get("url_contains"):
        needle = str(rule["url_contains"]).lower()
        if needle not in url:
            return False

    if rule.get("url_regex"):
        if not re.search(rule["url_regex"], url, re.I):
            return False

    if rule.get("evidence_attack_type_in"):
        allowed = {a.lower() for a in rule["evidence_attack_type_in"]}
        if attack not in allowed:
            return False

    if rule.get("evidence_regex"):
        if not re.search(rule["evidence_regex"], evidence_blob, re.I):
            return False

    if rule.get("severity_in"):
        allowed = {s.lower() for s in rule["severity_in"]}
        if severity not in allowed:
            return False

    if rule.get("min_severity"):
        if not _severity_at_least(severity, str(rule["min_severity"])):
            return False

    if rule.get("exclude_triage_false_positive"):
        triage = str(finding.get("triage_status") or "open").lower()
        if finding.get("false_positive") or triage == "false_positive":
            return False

    return True


def _matches_any(finding: dict[str, Any], rules: list[dict[str, Any]]) -> bool:
    return any(finding_matches_rule(finding, rule) for rule in rules)


def _count_matching(findings: list[dict[str, Any]], rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [f for f in findings if _matches_any(f, rules)]


def _category_histogram(findings: list[dict[str, Any]]) -> dict[str, int]:
    hist: dict[str, int] = {}
    for f in findings:
        cat = str(f.get("category") or "unknown")
        hist[cat] = hist.get(cat, 0) + 1
    return hist


def validate_portal_findings(
    portal: dict[str, Any],
    findings: list[dict[str, Any]],
    *,
    exclude_triage_false_positive: bool = True,
) -> dict[str, Any]:
    """
    Compare scan findings to portal expectations.

    - expected_signals: false negative check (must detect known issue classes)
    - forbidden_signals: false positive check (must not report on safe targets)
    """
    active_findings = list(findings)
    if exclude_triage_false_positive:
        active_findings = [
            f
            for f in active_findings
            if not f.get("false_positive")
            and str(f.get("triage_status") or "open").lower() != "false_positive"
        ]

    expected_results: list[dict[str, Any]] = []
    missed: list[dict[str, Any]] = []

    for signal in portal.get("expected_signals", []):
        rules = signal.get("match_any") or []
        if signal.get("match"):
            rules = [signal["match"]]
        matched = _count_matching(active_findings, rules)
        min_count = int(signal.get("min_count", 1))
        passed = len(matched) >= min_count
        entry = {
            "id": signal.get("id"),
            "description": signal.get("description"),
            "required_min": min_count,
            "matched_count": len(matched),
            "passed": passed,
            "sample_titles": [m.get("title") for m in matched[:5]],
        }
        expected_results.append(entry)
        if not passed:
            missed.append(entry)

    forbidden_results: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []

    for signal in portal.get("forbidden_signals", []):
        rule = signal.get("match") or {}
        matched = [f for f in active_findings if finding_matches_rule(f, rule)]
        entry = {
            "id": signal.get("id"),
            "description": signal.get("description"),
            "violation_count": len(matched),
            "passed": len(matched) == 0,
            "sample_titles": [m.get("title") for m in matched[:5]],
        }
        forbidden_results.append(entry)
        if matched:
            violations.append(entry)

    fn_failed = len(missed) > 0
    fp_failed = len(violations) > 0
    passed = not fn_failed and not fp_failed

    kind = portal.get("kind", "vulnerable")
    if kind == "safe":
        summary = (
            f"Negative control: FP violations={len(violations)}, findings={len(active_findings)}"
        )
    else:
        summary = (
            f"Vulnerable lab: missed signals={len(missed)}, "
            f"findings={len(active_findings)}, categories={len(_category_histogram(active_findings))}"
        )

    return {
        "portal_id": portal.get("id"),
        "portal_name": portal.get("name"),
        "url": portal.get("url"),
        "kind": kind,
        "passed": passed,
        "false_negative_failed": fn_failed,
        "false_positive_failed": fp_failed,
        "finding_count": len(findings),
        "finding_count_active": len(active_findings),
        "categories_found": _category_histogram(active_findings),
        "expected": {
            "signals": expected_results,
            "missed": missed,
        },
        "forbidden": {
            "signals": forbidden_results,
            "violations": violations,
        },
        "summary": summary,
    }


def build_scan_request_body(catalog: dict[str, Any], portal: dict[str, Any]) -> dict[str, Any]:
    """Build POST /scans/quick JSON body from catalog defaults + portal overrides."""
    modules = dict(catalog.get("default_scan_modules") or {})
    override = portal.get("scan_modules_override") or {}
    modules.update(override)
    threats = list(catalog.get("default_threat_types") or [])
    body: dict[str, Any] = {
        "url": portal["url"],
        "modules": modules,
        "threat_types": threats,
        "scan_instruction": (
            f"Benchmark validation scan for portal {portal.get('id')}. "
            "Authorized public lab — focus on reproducible signals only."
        ),
    }
    cfg: dict[str, Any] = {}
    if portal.get("insecure_tls"):
        cfg["verify_tls"] = False
    portal_cfg = portal.get("config")
    if isinstance(portal_cfg, dict):
        cfg.update(portal_cfg)
    # Benchmarks default to no Nuclei sandbox (often hangs on public labs).
    cfg.setdefault("enable_nuclei", False)
    cfg.setdefault("enable_oob", False)
    if cfg:
        body["config"] = cfg
    auth = portal.get("auth")
    auth_roles_cfg = portal.get("auth_roles")
    roles: list[dict[str, Any]] = []
    if isinstance(auth_roles_cfg, list):
        for raw in auth_roles_cfg:
            if not isinstance(raw, dict):
                continue
            if not (raw.get("username") or raw.get("cookies") or raw.get("bearer")):
                continue
            role = {"name": str(raw.get("name") or f"role{len(roles)+1}")}
            for key in ("username", "password", "bearer", "login_url", "cookies"):
                if raw.get(key) is not None:
                    role[key] = raw[key]
            roles.append(role)
    elif isinstance(auth, dict) and (auth.get("username") or auth.get("cookies") or auth.get("bearer")):
        role = {"name": str(auth.get("name") or "benchmark")}
        for key in ("username", "password", "bearer", "login_url", "cookies"):
            if auth.get(key) is not None:
                role[key] = auth[key]
        roles = [role]

    if roles:
        body["auth_roles"] = roles
        # Primary role → config.auth for crawl/active session.
        primary = roles[0]
        auth_cfg = dict(body.get("config") or {})
        nested = dict(auth_cfg.get("auth") or {})
        nested.update({k: v for k, v in primary.items() if v is not None})
        if isinstance(auth, dict):
            for key in ("verify_url", "login_url"):
                if auth.get(key) is not None:
                    nested[key] = auth[key]
        nested["enabled"] = True
        auth_cfg["auth"] = nested
        auth_cfg["auth_enabled"] = True
        body["config"] = auth_cfg

    extra_threats = portal.get("threat_types")
    if isinstance(extra_threats, list) and extra_threats:
        # Merge portal threats with defaults (preserve order, unique).
        merged: list[str] = []
        for t in list(threats) + list(extra_threats):
            if t not in merged:
                merged.append(t)
        body["threat_types"] = merged
    return body


def summarize_suite(results: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(results)
    skipped = sum(1 for r in results if r.get("skipped"))
    failed = sum(1 for r in results if not r.get("passed"))
    passed = total - failed
    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "all_passed": failed == 0 and total > 0,
        "results": results,
    }
