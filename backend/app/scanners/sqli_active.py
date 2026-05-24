"""Active SQL injection probes with proof in response."""

from collections.abc import Awaitable, Callable
from typing import Any

from app.fuzzers.baseline import compute_baseline, detect_anomalies
from app.fuzzers.engine import FuzzEngine
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

SQL_ERROR_MARKERS = (
    "sql syntax",
    "mysql",
    "postgresql",
    "sqlite",
    "ora-",
    "odbc",
    "unclosed quotation",
    "quoted string not properly terminated",
)

class _BuiltinSqliProbes:
    safe = [
        ("'", "quote break"),
        ("' OR '1'='1'--", "auth bypass"),
        ("1 AND 1=2 UNION SELECT 'WEBAUDIT_SQLI'--", "union marker"),
    ]
    full = safe + [
        ("1' AND SLEEP(3)--", "time-based"),
        ("' UNION SELECT NULL,NULL--", "union null"),
    ]


BUILTIN_SQLI_PROBES = _BuiltinSqliProbes()

PROBES_SAFE = BUILTIN_SQLI_PROBES.safe
PROBES_FULL = BUILTIN_SQLI_PROBES.full


OnScanProgress = Callable[[str, str, dict[str, Any]], Awaitable[None]]


async def attack_sqli(
    http: ScopedHttpClient,
    endpoints: list,
    *,
    safe_mode: bool = True,
    on_progress: OnScanProgress | None = None,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    from app.payloads.wordlist_loader import load_active_sqli_probes

    probes = load_active_sqli_probes(safe_mode=safe_mode)
    tested = 0
    max_tests = 80 if not safe_mode else 50

    for ep in endpoints[:40]:
        if tested >= max_tests:
            break
        params = dict(ep.parameters or {})
        if not params:
            if "?" not in ep.url:
                continue
            from urllib.parse import parse_qs, urlparse

            qs = parse_qs(urlparse(ep.url).query)
            params = {k: v[0] for k, v in qs.items()}
        if not params:
            continue

        for param_name in list(params.keys())[:3]:
            if tested >= max_tests:
                break
            baseline_params = dict(params)
            try:
                if ep.method.upper() == "GET":
                    base_resp = await http.get(FuzzEngine._build_url(ep.url, baseline_params))
                else:
                    base_resp = await http.post(ep.url, data=baseline_params)
                tx = http.transactions[-1]
                baseline = compute_baseline(base_resp, tx.get("timing_ms", 0))
            except Exception:
                continue

            for payload, label in probes:
                if on_progress:
                    await on_progress(
                        "sqli",
                        f"SQLi probe «{label}» → `{param_name}` @ {ep.url[:80]}",
                        {
                            "reasoning": f"Payload: {payload[:80]}",
                            "parameter": param_name,
                            "probe": label,
                            "url": ep.url,
                            "method": ep.method,
                        },
                    )
                test_params = dict(params)
                test_params[param_name] = payload
                try:
                    if ep.method.upper() == "GET":
                        resp = await http.get(FuzzEngine._build_url(ep.url, test_params))
                    else:
                        resp = await http.post(ep.url, data=test_params)
                    tx = http.transactions[-1]
                    timing = tx.get("timing_ms", 0)
                except Exception:
                    continue

                body = resp.text or ""
                body_l = body.lower()
                proof_parts: list[str] = []
                confirmed = False

                if "WEBAUDIT_SQLI" in body:
                    proof_parts.append("UNION marker WEBAUDIT_SQLI reflected in response")
                    confirmed = True
                if any(m in body_l for m in SQL_ERROR_MARKERS):
                    proof_parts.append("SQL error string in response body")
                    confirmed = True
                if payload.startswith("1' AND SLEEP") and timing > baseline.timing_ms * 2.5 + 2500:
                    proof_parts.append(f"Time delay {timing:.0f}ms vs baseline {baseline.timing_ms:.0f}ms")
                    confirmed = True
                if (
                    "auth bypass" in label
                    and resp.status_code == 200
                    and len(body) > baseline.content_length * 1.15
                    and baseline.status_code in (200, 401, 403)
                ):
                    proof_parts.append("Response body grew significantly vs baseline (possible bypass)")
                    confirmed = True

                anomalies = detect_anomalies(baseline, resp, timing, payload)
                if not confirmed and any(a["type"] == "sql_error" for a in anomalies):
                    confirmed = True
                    proof_parts.append("Fuzz anomaly: sql_error")

                if confirmed:
                    tested += 1
                    findings.append(
                        ScanFinding(
                            title=f"SQL injection confirmed ({label}) in {param_name}",
                            category="sqli",
                            severity="critical",
                            description=(
                                f"Active probe '{label}' on parameter '{param_name}' at {ep.url} "
                                f"produced verifiable SQLi indicators."
                            ),
                            evidence={
                                "attack_type": "sqli_active",
                                "url": ep.url,
                                "method": ep.method,
                                "parameter": param_name,
                                "payload": payload,
                                "probe": label,
                                "status": resp.status_code,
                                "timing_ms": timing,
                                "proof": "; ".join(proof_parts),
                                "response_preview": body[:400],
                                "confirmed": True,
                            },
                            reproduction_steps=[
                                f"{ep.method} {ep.url}",
                                f"Set {param_name}={payload}",
                            ],
                            confirmed=True,
                        )
                    )
                    break

    return findings
