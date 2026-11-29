"""Compliance pack status from findings (OWASP / PCI-ish / GDPR hygiene)."""

from __future__ import annotations

from typing import Any

# id → (title, categories that fail the control)
OWASP_TOP10 = [
    ("A01", "Broken Access Control", ("idor", "auth-bypass", "authz", "business-logic")),
    ("A02", "Cryptographic Failures", ("crypto", "jwt", "sensitive-data")),
    ("A03", "Injection", ("sqli", "xss", "ssti", "cmdi", "lfi", "path_traversal")),
    ("A05", "Security Misconfiguration", ("security-headers", "cms", "cms-cve", "clickjacking")),
    ("A07", "Identification & Auth Failures", ("auth-bypass", "auth-lockout", "jwt")),
    ("A08", "Software & Data Integrity", ("malware", "cms-cve")),
    ("A09", "Logging/Monitoring Failures", ()),  # informational — often N/A for DAST
    ("A10", "SSRF", ("ssrf", "oob")),
]

PCI_HINTS = [
    ("pci-tls", "TLS / HSTS", ("security-headers",)),
    ("pci-auth", "Auth & lockout", ("auth-bypass", "auth-lockout")),
    ("pci-xss", "XSS / injection", ("xss", "sqli")),
    ("pci-malware", "Malware / skimming", ("malware", "blacklist")),
]

GDPR_HINTS = [
    ("gdpr-pii", "PII exposure", ("sensitive-data",)),
    ("gdpr-access", "Unauthorized data access", ("idor", "auth-bypass")),
]


def _open_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        f
        for f in findings
        if not f.get("false_positive") and f.get("triage_status") != "false_positive"
    ]


def _failing(findings: list[dict[str, Any]], cats: tuple[str, ...]) -> list[dict[str, Any]]:
    if not cats:
        return []
    out = []
    for f in findings:
        c = str(f.get("category") or "").lower()
        if any(x in c for x in cats):
            if str(f.get("severity", "")).lower() in ("critical", "high", "medium"):
                out.append(f)
    return out


def build_compliance_status(findings: list[dict[str, Any]]) -> dict[str, Any]:
    open_f = _open_findings(findings)

    def pack(items: list) -> list[dict[str, Any]]:
        rows = []
        for row in items:
            cid, title, cats = row
            fails = _failing(open_f, cats)
            status = "pass" if not fails else "fail"
            if not cats:
                status = "manual"
            rows.append(
                {
                    "id": cid,
                    "title": title,
                    "status": status,
                    "fail_count": len(fails),
                    "sample_titles": [f.get("title") for f in fails[:3]],
                }
            )
        return rows

    owasp = pack(OWASP_TOP10)
    pci = pack(PCI_HINTS)
    gdpr = pack(GDPR_HINTS)
    return {
        "owasp_top10": owasp,
        "pci_dss_hygiene": pci,
        "gdpr_hygiene": gdpr,
        "summary_ru": (
            f"OWASP fail: {sum(1 for x in owasp if x['status']=='fail')}/{len(owasp)}; "
            f"PCI hygiene fail: {sum(1 for x in pci if x['status']=='fail')}/{len(pci)}; "
            f"GDPR hygiene fail: {sum(1 for x in gdpr if x['status']=='fail')}/{len(gdpr)}"
        ),
        "note_ru": "DAST-маппинг, не официальный аудит PCI/GDPR. Пункты без сигнала — manual.",
    }
