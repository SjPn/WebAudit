"""Human-readable impact, prevalence hints, and remediation per finding category."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

GUIDANCE_FILE = Path(__file__).resolve().parents[3] / "data" / "knowledge" / "finding_guidance.json"

# category / title hints -> guidance key in JSON
_CATEGORY_ALIASES: dict[str, str] = {
    "weak-credentials": "weak-credentials",
    "credential-test": "credential-test",
    "credential_spray": "weak-credentials",
    "auth-bypass": "auth-bypass",
    "auth_bypass": "auth-bypass",
    "open-redirect": "open_redirect",
    "open_redirect": "open_redirect",
    "path-traversal": "path_traversal",
    "path_traversal": "path_traversal",
    "lfi": "path_traversal",
    "command-injection": "command_injection",
    "command_injection": "command_injection",
    "header-injection": "header_injection",
    "database-exposure": "database-exposure",
    "env-exposure": "env-exposure",
    "hardcoded-secret": "hardcoded-secret",
    "secrets": "hardcoded-secret",
    "file-upload": "file-upload",
    "graphql_abuse": "graphql_abuse",
    "graphql": "graphql_abuse",
    "nosql_injection": "nosql_injection",
    "nosql": "nosql_injection",
    "ssti": "ssti",
    "xxe": "xxe",
    "waf": "waf",
    "cms": "cms",
    "policy": "cors",
    "security-headers": "security-headers",
    "security_headers": "security-headers",
    "cache-misconfiguration": "cache-misconfiguration",
    "cache_misconfiguration": "cache-misconfiguration",
    "clickjacking": "clickjacking",
    "admin-panel": "admin-panel",
    "admin_panel": "admin-panel",
    "rate-limit": "rate-limit",
    "rate_limit": "rate-limit",
    "path-discovery": "path-discovery",
    "path_discovery": "path-discovery",
    "false-positive": "false-positive",
    "false_positive": "false-positive",
}


def _resolve_key(category: str, title: str = "") -> str:
    cat = (category or "").strip().lower().replace(" ", "-")
    if cat in _CATEGORY_ALIASES:
        return _CATEGORY_ALIASES[cat]
    blob = f"{cat} {title}".lower()
    for kw, key in (
        ("xss", "xss"),
        ("sqli", "sqli"),
        ("sql injection", "sqli"),
        ("ssrf", "ssrf"),
        ("idor", "idor"),
        ("cors", "cors"),
        ("csrf", "csrf"),
        ("open redirect", "open_redirect"),
        ("credential", "weak-credentials"),
        ("password", "weak-credentials"),
        ("login", "weak-credentials"),
        ("upload", "file-upload"),
        ("phpmyadmin", "database-exposure"),
        ("adminer", "database-exposure"),
        (".env", "env-exposure"),
        ("secret", "hardcoded-secret"),
        ("jwt", "jwt"),
        ("graphql", "graphql_abuse"),
        ("nosql", "nosql_injection"),
        ("ssti", "ssti"),
        ("xxe", "xxe"),
        ("traversal", "path_traversal"),
        ("lfi", "path_traversal"),
        ("command injection", "command_injection"),
        ("waf", "waf"),
        ("cache", "cache-misconfiguration"),
        ("security-header", "security-headers"),
        ("hsts", "security-headers"),
        ("csp", "security-headers"),
    ):
        if kw in blob:
            return key
    return cat if cat else "default"


@lru_cache(maxsize=1)
def _load_guidance() -> dict[str, Any]:
    if not GUIDANCE_FILE.is_file():
        return {}
    return json.loads(GUIDANCE_FILE.read_text(encoding="utf-8"))


def guidance_for_category(category: str, title: str = "") -> dict[str, Any] | None:
    data = _load_guidance()
    key = _resolve_key(category, title)
    block = data.get(key) or data.get("default")
    if not block:
        return None
    return dict(block)


def attach_guidance_to_evidence(category: str, evidence: dict | None, *, title: str = "") -> dict:
    out = dict(evidence or {})
    g = guidance_for_category(category, title)
    if g:
        out["guidance"] = g
    return out


def human_description_appendix(category: str, title: str = "") -> str:
    """Short extra paragraph for DB description field."""
    g = guidance_for_category(category, title)
    if not g:
        return ""
    impact = g.get("impact_ru") or ""
    if not impact:
        return ""
    return f"\n\n— Чем грозит: {impact}"


def module_guide_for_config(scan_config: dict) -> list[dict[str, Any]]:
    """Explain each enabled scan module for the operator."""
    from app.knowledge.phase_playbooks import load_phase_playbooks

    playbooks = load_phase_playbooks()
    module_flags = {
        "recon": scan_config.get("enable_recon"),
        "waf_detect": scan_config.get("enable_waf_detect"),
        "crawl": scan_config.get("enable_crawl"),
        "dir_discovery": scan_config.get("enable_dir_discovery"),
        "security": scan_config.get("enable_security")
        or scan_config.get("enable_policy")
        or scan_config.get("enable_api_checks")
        or scan_config.get("enable_extended"),
        "credential_brute": scan_config.get("enable_credential_brute"),
        "active": scan_config.get("enable_active"),
        "secrets": scan_config.get("enable_secrets"),
        "fuzz": scan_config.get("enable_fuzz"),
        "browser": scan_config.get("enable_browser"),
        "infra": scan_config.get("enable_infra"),
    }
    out: list[dict[str, Any]] = []
    for mod_id, enabled in module_flags.items():
        if not enabled:
            continue
        pb = playbooks.get(mod_id) or playbooks.get(
            "active_exploit" if mod_id == "active" else mod_id
        )
        if not pb:
            continue
        out.append(
            {
                "module_id": mod_id,
                "goal": pb.get("goal"),
                "why": pb.get("why"),
                "techniques": pb.get("techniques") or [],
                "after_scan_ru": pb.get("after_scan_ru"),
            }
        )
    return out
