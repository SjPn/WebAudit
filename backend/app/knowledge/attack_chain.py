"""Suggest attack chains from scan findings."""

from __future__ import annotations

from typing import Any

# ordered category groups that form common paths
_CHAINS: list[tuple[str, tuple[str, ...]]] = [
    ("Recon → Exploit", ("path-discovery", "sqli", "xss")),
    ("SQLi → DB panel", ("sqli", "database-exposure", "admin-panel")),
    ("Exposure → Credentials", ("env-exposure", "hardcoded-secret", "weak-credentials")),
    ("Auth weakness", ("username-enum", "weak-credentials", "idor")),
    ("XSS → Session", ("xss", "insecure-cookie", "jwt")),
    ("SSRF → Internal", ("ssrf", "path-discovery")),
]


def _cats(findings: list[dict[str, Any]]) -> set[str]:
    return {str(f.get("category") or "").lower() for f in findings}


def suggest_attack_chains(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    present = _cats(findings)
    by_cat: dict[str, list[dict]] = {}
    for f in findings:
        c = str(f.get("category") or "").lower()
        by_cat.setdefault(c, []).append(f)

    chains: list[dict[str, Any]] = []
    for name, sequence in _CHAINS:
        matched = [c for c in sequence if c in present]
        if len(matched) < 2:
            continue
        steps = []
        for cat in matched:
            f = by_cat[cat][0]
            steps.append(
                {
                    "finding_id": f.get("id"),
                    "category": cat,
                    "title": f.get("title"),
                    "severity": f.get("severity"),
                }
            )
        chains.append({"name": name, "steps": steps, "narrative": " → ".join(matched)})

    # Link related findings explicitly stored
    for f in findings:
        rel = f.get("related_finding_ids") or []
        if len(rel) >= 1:
            chains.append(
                {
                    "name": "Operator-linked chain",
                    "steps": [{"finding_id": f.get("id"), "title": f.get("title")}],
                    "linked_ids": rel,
                    "narrative": "manual links",
                }
            )
    return chains[:10]
