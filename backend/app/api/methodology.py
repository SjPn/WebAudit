"""22-phase methodology (inspired by xalgorix) mapped to WEBAUDIT modules."""

METHODOLOGY_PHASES: dict[str, str] = {
    "recon": "Reconnaissance (subdomains, tech fingerprint)",
    "crawl": "Web crawl (forms, APIs, links)",
    "directory_discovery": "Directory & sensitive path discovery",
    "security_headers": "Security headers, cookies, clickjacking",
    "policy": "CSRF, CORS, open redirect, rate limits",
    "auth_session": "Authentication & session (login spray)",
    "injection": "Injection fuzzing (SQLi, XSS, …)",
    "ssrf": "SSRF testing",
    "idor": "IDOR / broken access control",
    "api_graphql": "API & GraphQL testing",
    "file_upload": "File upload attacks",
    "deserialization": "Deserialization / RCE probes (expert)",
    "business_logic": "Business logic & race (light)",
    "subdomain_takeover": "Subdomain takeover hints",
    "open_redirect": "Open redirect verification",
    "secrets": "Secrets & sensitive files",
    "cache_audit": "Cache/CDN behavior (safe)",
    "cloud_infra": "Cloud panels & infra exposure",
    "infra_tools": "Sandbox shell tools (nmap, MSF aux, AD/cloud playbooks)",
    "websocket": "WebSocket endpoints (discovery)",
    "cms": "CMS-specific probes",
    "active_exploit": "Active exploit verification",
    "fuzz_verify": "Fuzz finding re-verification",
    "waf_detect": "WAF / CDN detection",
    "browser": "Browser DAST (Playwright)",
    "oob": "Out-of-band blind SSRF/XSS (Interactsh)",
    "nuclei": "Nuclei template scan (CVE/misconfig)",
    "report": "Report & notifications",
}

DEFAULT_METHODOLOGY = list(METHODOLOGY_PHASES.keys())

# Maps methodology phase id → scan.config enable_* keys
PHASE_ENABLE_MAP: dict[str, list[str]] = {
    "recon": ["enable_recon"],
    "crawl": ["enable_crawl"],
    "directory_discovery": ["enable_dir_discovery"],
    "security_headers": ["enable_security"],
    "policy": ["enable_policy"],
    "auth_session": ["enable_credential_brute", "enable_active"],
    "injection": ["enable_fuzz"],
    "ssrf": ["enable_extended", "enable_fuzz"],
    "idor": ["enable_api_checks"],
    "api_graphql": ["enable_api_checks"],
    "file_upload": ["enable_active"],
    "deserialization": ["enable_fuzz"],
    "business_logic": ["enable_active"],
    "subdomain_takeover": ["enable_extended"],
    "open_redirect": ["enable_policy"],
    "secrets": ["enable_secrets"],
    "cache_audit": ["enable_cache_audit"],
    "cloud_infra": ["enable_extended", "enable_infra"],
    "infra_tools": ["enable_infra"],
    "websocket": ["enable_extended", "enable_recon"],
    "cms": ["enable_extended"],
    "active_exploit": ["enable_active"],
    "fuzz_verify": ["enable_fuzz_verify"],
    "waf_detect": ["enable_waf_detect"],
    "browser": ["enable_browser"],
    "oob": ["enable_oob"],
    "nuclei": ["enable_nuclei"],
    "report": [],
}


def phase_enabled(config: dict, phase_id: str) -> bool:
    selected = config.get("methodology_phases")
    if selected is not None and len(selected) > 0:
        if phase_id not in selected:
            return False
    keys = PHASE_ENABLE_MAP.get(phase_id, [])
    if not keys:
        return True
    return any(config.get(k, True) for k in keys)
