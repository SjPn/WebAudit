"""CMS version / plugin fingerprint vs local CVE hygiene catalog (SMB)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

_CATALOG: dict | None = None


def _catalog() -> dict:
    global _CATALOG
    if _CATALOG is not None:
        return _CATALOG
    roots = [
        Path(__file__).resolve().parents[3] / "data" / "knowledge" / "cms_cve_catalog.json",
        Path(__file__).resolve().parents[2] / "data" / "knowledge" / "cms_cve_catalog.json",
    ]
    for p in roots:
        if p.is_file():
            _CATALOG = json.loads(p.read_text(encoding="utf-8"))
            return _CATALOG
    _CATALOG = {}
    return _CATALOG


def _ver_tuple(v: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", v or "")
    return tuple(int(x) for x in parts[:4]) if parts else (0,)


def _older(current: str, minimum: str) -> bool:
    return _ver_tuple(current) < _ver_tuple(minimum)


async def check_cms_cve_hygiene(
    http: ScopedHttpClient,
    base_url: str,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    cat = _catalog()
    root = base_url.rstrip("/") + "/"

    # WordPress generator / readme
    wp_ver = None
    try:
        r = await http.get(urljoin(root, ""))
        body = r.text or ""
        m = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress\s+([0-9.]+)',
            body,
            re.I,
        )
        if not m:
            m = re.search(r"WordPress\s+([0-9.]+)", body, re.I)
        if m:
            wp_ver = m.group(1)
    except Exception:
        pass

    if not wp_ver:
        try:
            r = await http.get(urljoin(root, "readme.html"))
            m = re.search(r"Version\s+([0-9.]+)", r.text or "", re.I)
            if m and r.status_code == 200:
                wp_ver = m.group(1)
                findings.append(
                    ScanFinding(
                        title="WordPress readme.html exposed (version leak)",
                        category="cms",
                        severity="low",
                        description="Delete readme.html on production to reduce fingerprinting.",
                        evidence={
                            "attack_type": "cms_readme",
                            "url": urljoin(root, "readme.html"),
                            "version": wp_ver,
                        },
                    )
                )
        except Exception:
            pass

    wp_cat = cat.get("wordpress") or {}
    if wp_ver and wp_cat.get("core_min_safe") and _older(wp_ver, str(wp_cat["core_min_safe"])):
        findings.append(
            ScanFinding(
                title=f"WordPress core outdated ({wp_ver} < {wp_cat['core_min_safe']})",
                category="cms-cve",
                severity="high",
                description="Update WordPress core via admin → Updates (backup first).",
                evidence={
                    "attack_type": "cms_core_outdated",
                    "cms": "wordpress",
                    "version": wp_ver,
                    "min_safe": wp_cat["core_min_safe"],
                    "confirmed": False,
                },
                confirmed=False,
            )
        )

    # Plugin readme sniff
    plugins = (wp_cat.get("plugins") or {}) if isinstance(wp_cat, dict) else {}
    for slug, meta in list(plugins.items())[:12]:
        url = urljoin(root, f"wp-content/plugins/{slug}/readme.txt")
        try:
            r = await http.get(url)
        except Exception:
            continue
        if r.status_code != 200:
            continue
        text = r.text or ""
        m = re.search(r"Stable tag:\s*([0-9.]+)", text, re.I)
        ver = m.group(1) if m else None
        findings.append(
            ScanFinding(
                title=f"WordPress plugin detectable: {slug}"
                + (f" ({ver})" if ver else ""),
                category="cms",
                severity="info",
                description="Plugin readme is public — normal, but keep it updated.",
                evidence={
                    "attack_type": "cms_plugin_fingerprint",
                    "plugin": slug,
                    "version": ver,
                    "url": url,
                },
                diagnostic=True,
            )
        )
        min_safe = (meta or {}).get("min_safe")
        if ver and min_safe and _older(ver, str(min_safe)):
            findings.append(
                ScanFinding(
                    title=f"Plugin possibly outdated: {slug} {ver} < {min_safe}",
                    category="cms-cve",
                    severity="high",
                    description=(meta or {}).get("cve_note")
                    or "Update or remove this plugin.",
                    evidence={
                        "attack_type": "cms_plugin_outdated",
                        "plugin": slug,
                        "version": ver,
                        "min_safe": min_safe,
                        "confirmed": False,
                    },
                    confirmed=False,
                )
            )

    return findings
