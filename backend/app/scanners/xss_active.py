"""Active reflected XSS probes with unescaped-marker confirmation."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from app.fuzzers.engine import FuzzEngine
from app.fuzzers.injection_targets import expand_injection_targets
from app.fuzzers.param_priority import (
    should_skip_xss_param,
    sort_param_names,
    unescaped_xss_in_body,
    url_injection_score,
)
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

OnScanProgress = Callable[[str, str, dict[str, Any]], Awaitable[None]]

# Distinct marker so we can prove reflection without relying on alert() execution.
XSS_PROBES: list[tuple[str, str]] = [
    ("<script>alert('WEBAUDITXSS')</script>", "script tag"),
    ("'><img src=x onerror=alert('WEBAUDITXSS')>", "img onerror"),
    ('"><svg/onload=alert("WEBAUDITXSS")>', "svg onload"),
    ("WEBAUDITXSS\"><img src=x onerror=1>", "breakout img"),
]


async def attack_xss(
    http: ScopedHttpClient,
    endpoints: list,
    *,
    on_progress: OnScanProgress | None = None,
    stop_check: Callable[[], bool] | None = None,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    targets = expand_injection_targets(endpoints)
    ordered = sorted(
        targets,
        key=lambda t: (-url_injection_score(getattr(t, "url", "")), getattr(t, "url", "")),
    )[:30]
    tested = 0
    max_tests = 40

    for target in ordered:
        if tested >= max_tests or (stop_check and stop_check()):
            break
        params = dict(target.parameters)
        ep_url = target.url
        ep_method = target.method
        for param_name in sort_param_names(list(params.keys()))[:3]:
            if tested >= max_tests or (stop_check and stop_check()):
                break
            if should_skip_xss_param(param_name, ep_url):
                continue
            # Prefer name-like / message params for XSS; still allow id on xss_* paths
            url_l = ep_url.lower()
            if "xss" not in url_l and param_name.lower() in {"id", "uid", "user"}:
                continue

            for payload, label in XSS_PROBES:
                if stop_check and stop_check():
                    return findings
                tested += 1
                if on_progress:
                    await on_progress(
                        "xss",
                        f"XSS probe «{label}» → `{param_name}` @ {ep_url[:80]}",
                        {
                            "reasoning": f"Payload: {payload[:80]}",
                            "parameter": param_name,
                            "probe": label,
                            "url": ep_url,
                            "method": ep_method,
                        },
                    )
                test_params = dict(params)
                test_params[param_name] = payload
                try:
                    if ep_method == "GET":
                        resp = await http.get(FuzzEngine._build_url(ep_url, test_params))
                    else:
                        resp = await http.post(ep_url, data=test_params)
                except Exception:
                    continue
                body = resp.text or ""
                if not unescaped_xss_in_body(payload, body):
                    continue
                if "WEBAUDITXSS" not in body and "<script" not in body.lower() and "onerror=" not in body.lower():
                    continue
                from app.knowledge.proof_exploit import attach_proof_fields, extract_xss_proof

                poe = extract_xss_proof(body, payload) or "Unescaped XSS marker reflected"
                ev = attach_proof_fields(
                    {
                        "attack_type": "xss_active",
                        "url": ep_url,
                        "method": ep_method,
                        "parameter": param_name,
                        "payload": payload,
                        "probe": label,
                        "status": resp.status_code,
                        "proof": "Unescaped XSS payload reflected in HTML response",
                        "response_preview": body[:400],
                        "confirmed": True,
                    },
                    proof_of_exploit=poe,
                )
                findings.append(
                    ScanFinding(
                        title=f"Reflected XSS confirmed ({label}) in {param_name}",
                        category="xss",
                        severity="high",
                        description=(
                            f"Active XSS probe '{label}' on '{param_name}' at {ep_url} "
                            f"returned unescaped markup. Proof: {poe}"
                        ),
                        evidence=ev,
                        reproduction_steps=[
                            f"{ep_method} {ep_url}",
                            f"Set {param_name}={payload}",
                        ],
                        confirmed=True,
                    )
                )
                break  # one confirmed probe per param
    return findings
