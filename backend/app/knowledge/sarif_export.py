"""Export findings as SARIF 2.1.0 for CI gates."""

from __future__ import annotations

from typing import Any


_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def findings_to_sarif(
    findings: list[dict[str, Any]],
    *,
    tool_name: str = "WEBAUDIT",
    confirmed_only: bool = False,
) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        if f.get("false_positive") or f.get("triage_status") == "false_positive":
            continue
        if confirmed_only:
            ev = f.get("evidence") or {}
            if not (f.get("confirmed") or ev.get("confirmed") or f.get("triage_status") == "confirmed"):
                continue
        rule_id = str(f.get("category") or "web-finding").replace(" ", "-")[:64]
        sev = str(f.get("severity") or "info").lower()
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": rule_id},
                "defaultConfiguration": {"level": _LEVEL.get(sev, "note")},
            }
        uri = str(f.get("url") or "about:blank")
        msg = str(f.get("title") or f.get("description") or rule_id)[:500]
        results.append(
            {
                "ruleId": rule_id,
                "level": _LEVEL.get(sev, "note"),
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                        }
                    }
                ],
                "properties": {
                    "severity": sev,
                    "finding_id": f.get("id"),
                    "category": f.get("category"),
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
                        "name": tool_name,
                        "informationUri": "https://github.com/local/WEBAUDIT",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def sarif_gate_failed(sarif: dict[str, Any], *, fail_on: tuple[str, ...] = ("error",)) -> bool:
    for run in sarif.get("runs") or []:
        for r in run.get("results") or []:
            if r.get("level") in fail_on:
                return True
    return False
