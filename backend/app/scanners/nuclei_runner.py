"""Nuclei template runner (ProjectDiscovery — Xalgorix/CyberStrike recon stack)."""

from __future__ import annotations

import asyncio
import json
import shutil

from app.scanners.types import ScanFinding
from app.logging_config import get_logger

logger = get_logger(__name__)


async def run_nuclei(
    target_url: str,
    *,
    severity: str = "critical,high,medium",
    timeout: int = 300,
) -> list[ScanFinding]:
    if not shutil.which("nuclei"):
        return [
            ScanFinding(
                title="Nuclei not installed",
                category="nuclei",
                severity="info",
                description="Install nuclei CLI or use WEBAUDIT-Red sandbox.",
                evidence={"hint": "https://github.com/projectdiscovery/nuclei"},
                confirmed=False,
            )
        ]

    cmd = [
        "nuclei",
        "-u",
        target_url,
        "-severity",
        severity,
        "-jsonl",
        "-silent",
        "-timeout",
        "10",
        "-rate-limit",
        "30",
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        return [
            ScanFinding(
                title="Nuclei scan timed out",
                category="nuclei",
                severity="info",
                description=f"Exceeded {timeout}s",
                evidence={},
                confirmed=False,
            )
        ]
    except Exception as e:
        return [
            ScanFinding(
                title="Nuclei execution failed",
                category="nuclei",
                severity="info",
                description=str(e),
                evidence={"stderr": (stderr or b"").decode()[:500] if "stderr" in dir() else ""},
                confirmed=False,
            )
        ]

    findings: list[ScanFinding] = []
    for line in (stdout or b"").decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        name = item.get("info", {}).get("name") or item.get("template-id", "nuclei-finding")
        sev = (item.get("info", {}).get("severity") or "medium").lower()
        matched = item.get("matched-at") or item.get("host", target_url)
        findings.append(
            ScanFinding(
                title=f"[Nuclei] {name}",
                category="nuclei",
                severity=sev if sev in ("critical", "high", "medium", "low", "info") else "medium",
                description=item.get("info", {}).get("description", "")[:500],
                evidence={
                    "template": item.get("template-id"),
                    "matched_at": matched,
                    "type": item.get("type"),
                    "confirmed": True,
                },
                reproduction_steps=[f"nuclei -u {target_url} -t {item.get('template-id')}"],
                confirmed=True,
            )
        )
        if len(findings) >= 30:
            break

    if not findings and proc.returncode == 0:
        findings.append(
            ScanFinding(
                title="Nuclei completed — no template matches",
                category="nuclei",
                severity="info",
                description="Scan finished without critical/high/medium hits.",
                evidence={"target": target_url},
                confirmed=True,
            )
        )

    return findings
