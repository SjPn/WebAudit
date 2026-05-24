"""Passive recon: subdomains (crt.sh) and technology hints."""

import json
from urllib.parse import urlparse

import httpx

from app.logging_config import get_logger
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

logger = get_logger(__name__)


async def enumerate_subdomains_crtsh(domain: str) -> list[str]:
    hosts: list[str] = []
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                return hosts
            data = json.loads(resp.text)
            seen: set[str] = set()
            for entry in data[:200]:
                name = entry.get("name_value", "")
                for part in name.split("\n"):
                    h = part.strip().lower().removeprefix("*.")
                    if h.endswith(domain) and h not in seen:
                        seen.add(h)
                        hosts.append(h)
    except Exception as e:
        logger.debug("crtsh_failed", error=str(e))
    return hosts[:50]


async def run_recon(
    http: ScopedHttpClient,
    base_url: str,
    domain: str,
) -> tuple[list[ScanFinding], list[str]]:
    findings: list[ScanFinding] = []
    subdomains = await enumerate_subdomains_crtsh(domain)
    discovered_urls: list[str] = []

    if subdomains:
        findings.append(
            ScanFinding(
                title=f"Subdomains discovered via crt.sh ({len(subdomains)})",
                category="recon",
                severity="info",
                description=f"Certificate transparency listed {len(subdomains)} hostnames for {domain}.",
                evidence={
                    "attack_type": "subdomain_enum",
                    "hosts": subdomains[:30],
                    "confirmed": True,
                    "proof": f"Sample: {', '.join(subdomains[:5])}",
                },
                confirmed=True,
            )
        )
        for host in subdomains[:10]:
            discovered_urls.append(f"https://{host}/")

    try:
        resp = await http.get(base_url)
        headers = {k.lower(): v for k, v in resp.headers.items()}
        tech: list[str] = []
        if "server" in headers:
            tech.append(f"Server: {headers['server']}")
        if "x-powered-by" in headers:
            tech.append(f"X-Powered-By: {headers['x-powered-by']}")
        via = headers.get("via", "")
        if "cloudflare" in via.lower():
            tech.append("CDN: Cloudflare")
        if "render" in (resp.text or "").lower()[:500]:
            tech.append("Hosting: Render")
        if tech:
            findings.append(
                ScanFinding(
                    title="Technology / infrastructure fingerprint",
                    category="recon",
                    severity="info",
                    description="Response headers and body hints for stack fingerprinting.",
                    evidence={"attack_type": "tech_fingerprint", "signals": tech, "confirmed": True},
                    confirmed=True,
                )
            )
    except Exception:
        pass

    return findings, discovered_urls


def parse_domain(base_url: str) -> str:
    return urlparse(base_url).netloc.split(":")[0]
