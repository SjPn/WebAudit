"""MITRE ATT&CK and OWASP WSTG mapping for findings (CyberStrike / CAI alignment)."""

from __future__ import annotations

# category -> {mitre_technique, mitre_name, owasp_wstg, owasp_top10_2021}
TAXONOMY: dict[str, dict[str, str]] = {
    "xss": {
        "mitre_id": "T1059.007",
        "mitre_name": "Command and Scripting Interpreter: JavaScript",
        "owasp_wstg": "WSTG-INPV-01",
        "owasp_top10": "A03:2021-Injection",
    },
    "sqli": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-INPV-05",
        "owasp_top10": "A03:2021-Injection",
    },
    "ssrf": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-INPV-19",
        "owasp_top10": "A10:2021-SSRF",
    },
    "idor": {
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts",
        "owasp_wstg": "WSTG-ATHZ-04",
        "owasp_top10": "A01:2021-Broken Access Control",
    },
    "auth-bypass": {
        "mitre_id": "T1078",
        "mitre_name": "Valid Accounts",
        "owasp_wstg": "WSTG-ATHZ-02",
        "owasp_top10": "A01:2021-Broken Access Control",
    },
    "csrf": {
        "mitre_id": "T1189",
        "mitre_name": "Drive-by Compromise",
        "owasp_wstg": "WSTG-SESS-05",
        "owasp_top10": "A01:2021-Broken Access Control",
    },
    "cors": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-CLNT-07",
        "owasp_top10": "A05:2021-Security Misconfiguration",
    },
    "open_redirect": {
        "mitre_id": "T1566",
        "mitre_name": "Phishing",
        "owasp_wstg": "WSTG-CLNT-04",
        "owasp_top10": "A01:2021-Broken Access Control",
    },
    "hardcoded-secret": {
        "mitre_id": "T1552.001",
        "mitre_name": "Unsecured Credentials: Credentials In Files",
        "owasp_wstg": "WSTG-INFO-05",
        "owasp_top10": "A02:2021-Cryptographic Failures",
    },
    "env-exposure": {
        "mitre_id": "T1552.001",
        "mitre_name": "Unsecured Credentials",
        "owasp_wstg": "WSTG-CONF-02",
        "owasp_top10": "A05:2021-Security Misconfiguration",
    },
    "business-logic": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-BUSL-01",
        "owasp_top10": "A04:2021-Insecure Design",
    },
    "race-condition": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-BUSL-09",
        "owasp_top10": "A04:2021-Insecure Design",
    },
    "cms": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-INFO-02",
        "owasp_top10": "A06:2021-Vulnerable Components",
    },
    "websocket": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-CLNT-10",
        "owasp_top10": "A05:2021-Security Misconfiguration",
    },
    "graphql_abuse": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-APIT-01",
        "owasp_top10": "A05:2021-Security Misconfiguration",
    },
    "jwt": {
        "mitre_id": "T1550",
        "mitre_name": "Use Alternate Authentication Material",
        "owasp_wstg": "WSTG-SESS-10",
        "owasp_top10": "A07:2021-Identification and Authentication Failures",
    },
    "file-upload": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-BUSL-09",
        "owasp_top10": "A04:2021-Insecure Design",
    },
    "waf": {
        "mitre_id": "T1190",
        "mitre_name": "Exploit Public-Facing Application",
        "owasp_wstg": "WSTG-INFO-04",
        "owasp_top10": "A05:2021-Security Misconfiguration",
    },
}

DEFAULT_TAXONOMY = {
    "mitre_id": "T1190",
    "mitre_name": "Exploit Public-Facing Application",
    "owasp_wstg": "WSTG-TEST",
    "owasp_top10": "A05:2021-Security Misconfiguration",
}


def enrich_evidence(category: str, evidence: dict | None) -> dict:
    out = dict(evidence or {})
    tax = TAXONOMY.get(category, DEFAULT_TAXONOMY)
    out.setdefault("mitre_attack", tax["mitre_id"])
    out.setdefault("mitre_name", tax["mitre_name"])
    out.setdefault("owasp_wstg", tax["owasp_wstg"])
    out.setdefault("owasp_top10", tax["owasp_top10"])
    return out
