"""SARIF 2.1.0 export for CI / GitHub Code Scanning (AIPTX / enterprise pattern)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.storage.models import Finding, Scan, Target


def _severity_level(sev: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }.get(sev.lower(), "warning")


def build_sarif(scan: Scan, target: Target, findings: list[Finding]) -> dict[str, Any]:
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        rule_id = f.category or "finding"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
                "defaultConfiguration": {"level": _severity_level(f.severity.value)},
            }
        ev = f.evidence or {}
        results.append(
            {
                "ruleId": rule_id,
                "level": _severity_level(f.severity.value),
                "message": {"text": f.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target.base_url},
                        }
                    }
                ],
                "properties": {
                    "cvss": f.cvss_score,
                    "description": f.description[:2000],
                    "confirmed": ev.get("confirmed"),
                    "mitre_attack": ev.get("mitre_attack"),
                    "owasp_wstg": ev.get("owasp_wstg"),
                    "scan_id": scan.id,
                    "finding_id": f.id,
                },
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WEBAUDIT",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/",
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": scan.status.value in ("completed", "stopped"),
                        "startTimeUtc": (scan.started_at or datetime.now(timezone.utc)).isoformat(),
                    }
                ],
                "results": results,
            }
        ],
    }
