"""Re-verify high-severity fuzz findings (exploit verification phase)."""

from app.fuzzers.engine import FuzzEngine
from app.fuzzers.verifier import classify_confirmation
from app.fuzzers.baseline import compute_baseline, detect_anomalies
from app.scanners.http_client import ScopedHttpClient
from app.scanners.waf_detect import is_waf_or_block_response
from app.scanners.types import ScanFinding


async def verify_fuzz_findings(
    http: ScopedHttpClient,
    findings: list,
) -> list[ScanFinding]:
    """Downgrade or confirm stored fuzz findings."""
    results: list[ScanFinding] = []
    fuzz_like = []
    for f in findings:
        if f.category not in (
            "xss", "sqli", "ssti", "ssrf", "path_traversal", "lfi", "prototype_pollution",
            "nosql_injection", "command_injection", "header_injection", "xxe",
        ):
            continue
        sev = getattr(f.severity, "value", str(f.severity)).lower()
        if sev in ("high", "critical"):
            fuzz_like.append(f)

    for finding in fuzz_like[:20]:
        ev = finding.evidence or {}
        url = ev.get("url")
        param = ev.get("parameter")
        payload = ev.get("payload")
        if not url or not param or not payload:
            continue

        params = {param: "1"}
        try:
            base_resp = await http.get(FuzzEngine._build_url(url, params))
            test_params = {param: payload}
            test_resp = await http.get(FuzzEngine._build_url(url, test_params))
            tx = http.transactions[-1]
            baseline = compute_baseline(base_resp, tx.get("timing_ms", 0))
            timing = tx.get("timing_ms", 0)
        except Exception:
            continue

        blocked, waf_name = is_waf_or_block_response(
            test_resp.status_code, test_resp.text or "", dict(test_resp.headers)
        )
        if blocked:
            results.append(
                ScanFinding(
                    title=f"[Downgraded] WAF block — not {finding.category}",
                    category="false-positive",
                    severity="info",
                    description=(
                        f"Original finding '{finding.title}' likely caused by {waf_name}, not application bug."
                    ),
                    evidence={
                        "original_finding_id": finding.id,
                        "waf": waf_name,
                        "payload": payload,
                        "confirmed": False,
                        "proof": f"Probe returned block page (HTTP {test_resp.status_code})",
                    },
                    confirmed=False,
                )
            )
            continue

        anomalies = detect_anomalies(baseline, test_resp, timing, payload)
        confirmed = classify_confirmation(anomalies, payload)
        if not confirmed:
            results.append(
                ScanFinding(
                    title=f"[Downgraded] Unconfirmed {finding.category}",
                    category="false-positive",
                    severity="info",
                    description="Re-test did not reproduce strong anomalies.",
                    evidence={"original_finding_id": finding.id, "anomalies": anomalies, "confirmed": False},
                    confirmed=False,
                )
            )
        else:
            results.append(
                ScanFinding(
                    title=f"[Re-verified] {finding.title}",
                    category=finding.category,
                    severity=finding.severity.value,
                    description=f"Exploit verification reproduced: {finding.description}",
                    evidence={
                        **ev,
                        "verified": True,
                        "anomalies": anomalies,
                        "confirmed": True,
                        "proof": "; ".join(a["type"] for a in anomalies),
                    },
                    reproduction_steps=finding.reproduction_steps or [],
                    confirmed=True,
                )
            )
    return results
