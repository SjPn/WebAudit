"""OOB-based blind SSRF / XSS / XXE detection (CyberStrike / Burp Collaborator pattern)."""

from __future__ import annotations

from app.oob.client import register_oob_session, wait_for_interactions
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding
from app.logging_config import get_logger

logger = get_logger(__name__)


async def run_oob_phase(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    session = await register_oob_session()
    if not session:
        logger.warning("oob_register_unavailable")
        return [
            ScanFinding(
                title="OOB server unavailable",
                category="oob",
                severity="info",
                description="Could not register Interactsh session — skip blind OOB tests.",
                evidence={"hint": "Check network or configure OOB_SERVERS in .env"},
                confirmed=False,
            )
        ]

    oob_url = session.url("ssrf")
    oob_xss = session.url("xss")

    # SSRF probes on common params
    from urllib.parse import urlencode, urlparse, urlunparse, parse_qs

    tested = 0
    for ep in endpoints[:25]:
        parsed = urlparse(ep.url)
        qs = parse_qs(parsed.query)
        ssrf_params = [p for p in qs if p.lower() in ("url", "uri", "redirect", "next", "dest", "path", "file")]
        for pname in ssrf_params[:2]:
            tqs = dict(qs)
            tqs[pname] = [oob_url]
            test_url = urlunparse(parsed._replace(query=urlencode(tqs, doseq=True)))
            try:
                await http.get(test_url)
                tested += 1
            except Exception:
                pass

    # Blind XSS probe in search-like params
    for ep in endpoints[:15]:
        parsed = urlparse(ep.url)
        qs = parse_qs(parsed.query)
        for pname in list(qs.keys())[:3]:
            if pname.lower() in ("q", "search", "query", "name", "s"):
                tqs = dict(qs)
                tqs[pname] = [f'"><img src={oob_xss}>']
                test_url = urlunparse(parsed._replace(query=urlencode(tqs, doseq=True)))
                try:
                    await http.get(test_url)
                    tested += 1
                except Exception:
                    pass

    interactions = await wait_for_interactions(session, wait_seconds=14.0)
    if interactions:
        for i, inter in enumerate(interactions[:5]):
            findings.append(
                ScanFinding(
                    title=f"OOB interaction detected (#{i + 1})",
                    category="oob",
                    severity="high",
                    description=(
                        "Out-of-band callback received — likely blind SSRF, XSS, or XXE. "
                        "Verify manually with Collaborator-style correlation."
                    ),
                    evidence={
                        "oob_subdomain": session.subdomain,
                        "interaction": {
                            k: str(v)[:500]
                            for k, v in inter.items()
                            if k in ("protocol", "remote-address", "raw-request", "timestamp")
                        },
                        "tests_sent": tested,
                        "confirmed": True,
                    },
                    reproduction_steps=[
                        f"Payload referenced: {oob_url}",
                        "Check OOB poll for full raw request",
                    ],
                    confirmed=True,
                )
            )
    else:
        findings.append(
            ScanFinding(
                title="OOB phase completed — no callbacks",
                category="oob",
                severity="info",
                description=f"Sent {tested} OOB payloads; no interaction within timeout.",
                evidence={"oob_subdomain": session.subdomain, "tests_sent": tested},
                confirmed=True,
            )
        )

    return findings
