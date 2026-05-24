"""CMS fingerprinting and common misconfiguration probes."""

from __future__ import annotations

from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

CMS_SIGNATURES: list[tuple[str, str, list[str], list[str]]] = [
    # (cms_name, path, body_markers, header_markers)
    ("WordPress", "/wp-login.php", ["wordpress", "wp-login"], []),
    ("WordPress", "/wp-content/", [], ["wp-content"]),
    ("WordPress", "/xmlrpc.php", ["xmlrpc"], []),
    ("Drupal", "/user/login", ["drupal"], ["drupal"]),
    ("Drupal", "/CHANGELOG.txt", ["drupal"], []),
    ("Joomla", "/administrator/", ["joomla"], []),
    ("Joomla", "/configuration.php", [], []),
    ("Magento", "/admin/", ["magento"], []),
]

CMS_RISKY_PATHS = [
    ("/wp-config.php.bak", "WordPress config backup"),
    ("/.git/HEAD", "Git repository exposed"),
    ("/readme.html", "WordPress readme exposed"),
    ("/install.php", "CMS install wizard"),
]


async def probe_cms(http: ScopedHttpClient, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    detected: set[str] = set()

    for cms_name, path, body_m, header_m in CMS_SIGNATURES:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            resp = await http.get(url)
        except Exception:
            continue
        body_l = (resp.text or "").lower()
        headers_l = " ".join(f"{k}:{v}" for k, v in resp.headers.items()).lower()
        if resp.status_code in (200, 301, 302, 403) and (
            any(m in body_l for m in body_m if m)
            or any(m in headers_l for m in header_m if m)
            or (path.endswith("wp-login.php") and resp.status_code == 200)
        ):
            if cms_name not in detected:
                detected.add(cms_name)
                findings.append(
                    ScanFinding(
                        title=f"{cms_name} CMS detected",
                        category="cms",
                        severity="info",
                        description=f"Fingerprint matched at {path}",
                        evidence={
                            "attack_type": "cms_fingerprint",
                            "cms": cms_name,
                            "url": url,
                            "status": resp.status_code,
                            "confirmed": True,
                        },
                        reproduction_steps=[f"GET {url}"],
                        confirmed=True,
                    )
                )

    for path, label in CMS_RISKY_PATHS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            resp = await http.get(url)
        except Exception:
            continue
        if resp.status_code == 200 and len(resp.text or "") > 10:
            if path == "/.git/HEAD" and "ref:" not in (resp.text or ""):
                continue
            findings.append(
                ScanFinding(
                    title=f"Sensitive CMS path exposed: {label}",
                    category="cms",
                    severity="high",
                    description=f"{path} returned HTTP 200 with content.",
                    evidence={
                        "attack_type": "cms_exposure",
                        "url": url,
                        "status": resp.status_code,
                        "confirmed": True,
                    },
                    reproduction_steps=[f"GET {url}"],
                    confirmed=True,
                )
            )

    return findings
