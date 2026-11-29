"""Run active security modules based on scan config."""

from app.scanners.auth_bypass import check_vertical_auth_bypass
from app.scanners.business_logic import check_business_logic
from app.scanners.cms_probe import probe_cms
from app.scanners.graphql_checker import check_graphql
from app.scanners.idor_checker import check_idor
from app.scanners.jwt_checker import check_json_mass_assignment, check_jwt_in_responses
from app.scanners.workflow_bypass import check_workflow_bypass
from app.scanners.malware_blacklist import check_malware_and_blacklist
from app.scanners.cms_cve import check_cms_cve_hygiene
from app.scanners.websocket_discovery import discover_websockets
from app.scanners.websocket_tester import test_websocket_endpoints
from app.scanners.policy_checks import (
    check_clickjacking,
    check_cors,
    check_csrf_on_forms,
    check_open_redirects,
    check_rate_limit_light,
)
from app.scanners.security_headers import check_security_headers
from app.scanners.sensitive_data import check_sensitive_data
from app.scanners.ssrf_extended import check_extended_ssrf
from app.scanners.subdomain_check import check_subdomain_takeover_hints
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding


def _logic_enabled(config: dict, name: str) -> bool:
    logic = config.get("logic_threats") or []
    if not logic:
        return True
    return name in logic


async def run_security_phase(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    config: dict,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    safe_mode = bool(config.get("safe_mode", True))

    if config.get("enable_security", True):
        findings.extend(await check_security_headers(http, base_url))
        findings.extend(await check_clickjacking(http, base_url))

    if config.get("enable_policy", True):
        if _logic_enabled(config, "csrf"):
            findings.extend(await check_csrf_on_forms(endpoints))
        if _logic_enabled(config, "cors"):
            findings.extend(await check_cors(http, endpoints))
        if _logic_enabled(config, "open_redirect"):
            findings.extend(await check_open_redirects(http, endpoints, safe_mode))
        findings.extend(await check_rate_limit_light(http, base_url))

    if config.get("enable_api_checks", True):
        if _logic_enabled(config, "idor"):
            findings.extend(await check_idor(http, endpoints))
        if _logic_enabled(config, "jwt"):
            findings.extend(await check_jwt_in_responses(http, base_url, endpoints))
            findings.extend(await check_json_mass_assignment(http, endpoints))
        if _logic_enabled(config, "graphql_abuse"):
            findings.extend(await check_graphql(http, base_url, endpoints))

    if config.get("enable_extended", True):
        if _logic_enabled(config, "ssrf"):
            cb = config.get("on_scan_progress")
            if cb:
                if safe_mode:
                    await cb(
                        "ssrf",
                        "SSRF extended (metadata URLs) — пропущено: safe_mode",
                        {
                            "reasoning": (
                                "Полные SSRF payload (127.0.0.1, 169.254.169.254) только без safe_mode. "
                                "В fuzz при safe_mode SSRF тоже не подставляется — включите Red preset или снимите safe_mode."
                            ),
                            "skipped": True,
                        },
                    )
                else:
                    await cb(
                        "ssrf",
                        "SSRF extended: cloud metadata и internal URL в параметрах url/redirect…",
                        {
                            "reasoning": "Проверка отражения metadata (AWS/GCP) в ответе.",
                        },
                    )
            findings.extend(await check_extended_ssrf(http, endpoints, safe_mode))
        findings.extend(await check_sensitive_data(http, base_url, endpoints))
        findings.extend(await check_subdomain_takeover_hints(http, base_url))
        if _phase_selected(config, "cms"):
            findings.extend(await probe_cms(http, base_url))
            findings.extend(await check_cms_cve_hygiene(http, base_url))

        # SMB additive: malware / blacklist heuristics (safe, remote)
        if config.get("enable_smb_checks", True) or config.get("scan_profile") in (
            "assurance",
            "smb",
            "lab",
        ):
            findings.extend(await check_malware_and_blacklist(http, base_url, endpoints))

    if _phase_selected(config, "websocket"):
        findings.extend(await discover_websockets(http, base_url, endpoints))
        page_urls = [base_url] + [getattr(e, "url", "") for e in endpoints[:20]]

        async def _get_text(url: str) -> str:
            r = await http.get(url)
            return r.text or ""

        findings.extend(
            await test_websocket_endpoints(base_url, page_urls, _get_text)
        )

    if _phase_selected(config, "business_logic"):
        findings.extend(
            await check_business_logic(http, base_url, endpoints, safe_mode=safe_mode)
        )
        findings.extend(
            await check_workflow_bypass(http, base_url, endpoints, safe_mode=safe_mode)
        )

    if _logic_enabled(config, "auth_bypass"):
        findings.extend(await check_vertical_auth_bypass(http, base_url, endpoints))

    return findings


def _phase_selected(config: dict, phase_id: str) -> bool:
    selected = config.get("methodology_phases")
    if not selected:
        return True
    return phase_id in selected
