"""Main scan orchestration pipeline."""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.browser.playwright_engine import PlaywrightEngine
from app.config import get_settings
from app.fuzzers.engine import FuzzEngine
from app.payloads.catalog import PayloadType
from app.logging_config import get_logger
from app.scanners.auth_helper import apply_auth, auth_config_from_scan
from app.scanners.crawler import WebCrawler
from app.scanners.http_client import ScopedHttpClient
from app.scanners.js_analyzer import JavaScriptAnalyzer
from app.scanners.secrets import SecretScanner
from app.api.methodology import phase_enabled
from app.api.scan_activity import emit_scan_event
from app.scanners.activity_detail import (
    activity_detail,
    activity_from_finding,
    merge_detail,
)
from app.scanners.security_header_audit import collect_security_header_activities
from app.ai.guardrails import sanitize_scan_instruction
from app.notifications.webhook import notify_finding
from app.security.dedup import finding_fingerprint
from app.security.taxonomy import enrich_evidence
from app.scanners.session_context import build_session_context
from app.scanners.oob_scanner import run_oob_phase
from app.scanners.nuclei_runner import run_nuclei
from app.scanners.idor_cross_role import check_cross_role_idor
from app.scanners.websocket_tester import test_websocket_endpoints
from app.config import get_settings as app_settings
from app.scanners.active_exploit import run_active_exploit_phase
from app.scanners.dir_discovery import discover_paths
from app.scanners.recon import parse_domain, run_recon
from app.scanners.security_suite import run_security_phase
from app.scanners.types import ScanFinding
from app.scanners.verify_findings import verify_fuzz_findings
from app.scanners.waf_detect import detect_waf
from app.storage.models import (
    Endpoint,
    Finding,
    FindingSeverity,
    HttpTransaction,
    Scan,
    ScanStatus,
    Screenshot,
    Target,
)

logger = get_logger(__name__)
settings = get_settings()

SEVERITY_MAP = {
    "critical": FindingSeverity.CRITICAL,
    "high": FindingSeverity.HIGH,
    "medium": FindingSeverity.MEDIUM,
    "low": FindingSeverity.LOW,
    "info": FindingSeverity.INFO,
}

CVSS_DEFAULTS = {
    "xss": 6.1,
    "sqli": 9.8,
    "ssrf": 8.6,
    "path_traversal": 7.5,
    "hardcoded-secret": 9.1,
    "env-exposure": 9.1,
    "git-exposure": 7.5,
    "admin-panel": 3.1,
    "csrf": 6.5,
    "cors": 7.5,
    "idor": 8.1,
    "jwt": 7.5,
    "graphql_abuse": 5.3,
    "security-headers": 4.3,
    "clickjacking": 4.3,
    "nosql_injection": 8.1,
    "weak-credentials": 9.8,
    "file-upload": 9.1,
    "credential-test": 3.0,
    "cms": 5.3,
    "websocket": 3.1,
    "auth-bypass": 8.1,
    "business-logic": 6.5,
    "race-condition": 7.5,
    "oob": 8.6,
    "nuclei": 7.5,
}


class ScanOrchestrator:
    def __init__(self, db: AsyncSession, scan_id: str) -> None:
        self.db = db
        self.scan_id = scan_id
        self._stopped = False
        self._paused = False
        self._ep_saved = 0
        self._tx_saved = 0
        self._finding_keys: set[str] = set()

    def stop(self) -> None:
        self._stopped = True

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    def _should_stop(self) -> bool:
        return self._stopped

    async def _wait_if_paused(self, scan: Scan) -> None:
        import asyncio

        while self._paused and not self._stopped:
            scan.status = ScanStatus.PAUSED
            await self.db.commit()
            await self._notify_progress()
            await asyncio.sleep(0.8)
            await self.db.refresh(scan)
            if not self._paused:
                scan.status = ScanStatus.RUNNING
                await self.db.commit()
                break

    async def _phase_gate(self, scan: Scan) -> bool:
        """Wait while paused; return True if scan should abort."""
        await self._wait_if_paused(scan)
        return self._should_stop()

    async def _get_scan_and_target(self) -> tuple[Scan, Target]:
        result = await self.db.execute(
            select(Scan).where(Scan.id == self.scan_id)
        )
        scan = result.scalar_one()
        result = await self.db.execute(select(Target).where(Target.id == scan.target_id))
        target = result.scalar_one()
        if scan.emergency_stopped:
            self._stopped = True
        return scan, target

    async def _notify_progress(self) -> None:
        from app.api.scan_events import notify_scan_progress

        await notify_scan_progress(self.scan_id)

    async def _update_phase(self, scan: Scan, phase: str, percent: float) -> None:
        scan.current_phase = phase
        scan.progress_percent = percent
        phases = dict(scan.phases or {})
        for name, data in phases.items():
            if name != phase and data.get("status") == "running":
                phases[name] = {**data, "status": "completed", "percent": data.get("percent", 100)}
        phases[phase] = {"status": "running", "percent": percent}
        scan.phases = phases
        await self.db.commit()
        await self._notify_progress()

    def _cfg(self, scan: Scan, key: str, default: bool = True) -> bool:
        return bool(scan.config.get(key, default))

    def _phase_ok(self, scan: Scan, phase_id: str) -> bool:
        return phase_enabled(scan.config, phase_id)

    async def _event(
        self,
        scan: Scan,
        event_type: str,
        message: str,
        *,
        level: str = "info",
        detail: dict | None = None,
    ) -> None:
        await emit_scan_event(
            self.db,
            self.scan_id,
            event_type,
            message,
            level=level,
            detail=detail,
            commit=True,
        )

    async def _activity(
        self,
        scan: Scan,
        event_type: str,
        message: str,
        activity: dict,
        *,
        level: str = "info",
        extra: dict | None = None,
    ) -> None:
        await self._event(
            scan,
            event_type,
            message,
            level=level,
            detail=merge_detail(extra, activity),
        )

    async def _emit_finding_activity(
        self, scan: Scan, sf: ScanFinding, *, module: str
    ) -> None:
        detail = activity_from_finding(sf, module=module)
        lvl = "warning" if detail.get("verdict") == "vulnerable" else "info"
        await self._activity(scan, "finding", sf.title, detail, level=lvl)

    def _payload_types(self, scan: Scan) -> list[PayloadType] | None:
        raw = scan.config.get("threat_types") or []
        types: list[PayloadType] = []
        for name in raw:
            try:
                types.append(PayloadType(name))
            except ValueError:
                continue
        return types or None

    def _confirmed_only(self, scan: Scan) -> bool:
        return bool(scan.config.get("confirmed_only"))

    async def _load_endpoints(self) -> list[Endpoint]:
        result = await self.db.execute(
            select(Endpoint).where(Endpoint.scan_id == self.scan_id)
        )
        return list(result.scalars().all())

    async def run(self) -> None:
        scan, target = await self._get_scan_and_target()

        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.now(timezone.utc)
        await self.db.commit()

        scope = ScopeEnforcer(
            domain=target.domain,
            base_url=target.base_url,
            scope_patterns=target.scope_patterns,
            authorized=True,
        )
        rate_limiter = RateLimiter(target.rate_limit_rps)
        safe_mode = bool(scan.config.get("safe_mode", target.safe_mode))
        payload_types = self._payload_types(scan)

        raw_instruction = (scan.config.get("scan_instruction") or "").strip()
        instruction = sanitize_scan_instruction(raw_instruction)
        if raw_instruction and instruction != raw_instruction:
            cfg = dict(scan.config)
            cfg["scan_instruction"] = instruction
            scan.config = cfg
        if instruction:
            await self._event(
                scan,
                "instruction",
                "Custom scan instruction loaded",
                detail={"instruction": instruction[:500]},
            )

        try:
            if self._cfg(scan, "enable_recon") and self._phase_ok(scan, "recon"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_recon(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_waf_detect") and self._phase_ok(scan, "waf_detect"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_waf(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_crawl") and self._phase_ok(scan, "crawl"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_crawl(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            auth_roles = scan.config.get("auth_roles") or []
            if auth_roles:
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_session_context(scan, target, scope, rate_limiter, auth_roles)

            if self._cfg(scan, "enable_dir_discovery") and self._phase_ok(scan, "directory_discovery"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_dir_discovery(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if (
                self._phase_ok(scan, "security_headers")
                and (
                    self._cfg(scan, "enable_security")
                    or self._cfg(scan, "enable_policy")
                    or self._cfg(scan, "enable_api_checks")
                    or self._cfg(scan, "enable_extended")
                )
            ):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_security_suite(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_active") and self._phase_ok(scan, "active_exploit"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_active_exploit(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_secrets") and self._phase_ok(scan, "secrets"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_secrets(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_fuzz") and self._phase_ok(scan, "injection"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_fuzz(
                    scan, target, scope, rate_limiter, safe_mode, payload_types
                )
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_fuzz_verify", True) and self._phase_ok(scan, "fuzz_verify"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_verify_findings(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_oob", app_settings().enable_oob_default) and self._phase_ok(scan, "oob"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_oob(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_nuclei", app_settings().enable_nuclei_default) and self._phase_ok(scan, "nuclei"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_nuclei(scan, target)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            auth_roles = scan.config.get("auth_roles") or []
            if auth_roles and self._phase_ok(scan, "idor"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_cross_role_idor(scan, target, scope, rate_limiter, auth_roles)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_browser", False) and self._phase_ok(scan, "browser"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_browser(scan, scope, target)

            await self._event(scan, "complete", "Scan pipeline finished", level="info")
            await self._finalize(scan, ScanStatus.COMPLETED)
            await self._notify_scan_complete(scan, target)
        except Exception as e:
            logger.exception("scan_failed", scan_id=self.scan_id)
            scan.status = ScanStatus.ERROR
            scan.error_message = str(e)
            scan.completed_at = datetime.now(timezone.utc)
            await self.db.commit()

    async def _flush_crawl_progress(
        self,
        scan: Scan,
        http: ScopedHttpClient,
        crawler: WebCrawler,
        *,
        force: bool = False,
    ) -> None:
        visited = len(crawler.visited)
        new_eps = crawler.endpoints[self._ep_saved :]
        if not new_eps and not force and visited % 3 != 0:
            return
        for ep in new_eps:
            self.db.add(
                Endpoint(
                    scan_id=self.scan_id,
                    url=ep.url,
                    method=ep.method,
                    content_type=ep.content_type,
                    parameters=ep.parameters,
                    forms=ep.forms,
                    discovered_via=ep.discovered_via,
                    tags=ep.tags,
                )
            )
        self._ep_saved = len(crawler.endpoints)
        await self._save_transactions(http, commit=False)
        pct = 10.0 + (30.0 * min(visited / max(crawler.max_pages, 1), 1.0))
        scan.current_phase = "crawl"
        scan.progress_percent = min(pct, 39.0)
        phases = dict(scan.phases or {})
        phases["crawl"] = {"status": "running", "percent": scan.progress_percent}
        scan.phases = phases
        await self.db.commit()
        await self._notify_progress()

    async def _phase_recon(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "recon", 5.0)
        await self._activity(
            scan,
            "phase",
            "Reconnaissance started",
            activity_detail(
                module="recon",
                step="Reconnaissance",
                verdict="info",
                reasoning="Map attack surface: subdomains (crt.sh), technology fingerprint, extra hosts.",
                steps=[
                    "Resolve base URL and domain",
                    "Query certificate transparency (crt.sh) for subdomains",
                    "Fingerprint technologies from HTTP response",
                    "Record discovered hosts in scope",
                ],
                command=f"GET {target.base_url}",
                url=target.base_url,
            ),
            extra={"phase": "recon"},
        )
        domain = parse_domain(target.base_url)
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            recon_findings, extra_urls = await run_recon(http, target.base_url, domain)
            await self._save_suite_findings(scan, recon_findings, module="recon")
            for u in extra_urls[:5]:
                await self._event(scan, "recon", f"Discovered host: {u}", detail={"url": u})
            await self._save_transactions(http)
        await self._update_phase(scan, "recon", 8.0)

    async def _phase_waf(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "waf", 9.0)
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            await self._activity(
                scan,
                "phase",
                "WAF/CDN detection",
                activity_detail(
                    module="waf_detect",
                    step="WAF probe",
                    command=f"GET {target.base_url}",
                    url=target.base_url,
                    verdict="info",
                    reasoning="Send baseline and probe requests; compare headers/body for CDN/WAF signatures.",
                    steps=[
                        "Baseline GET to origin",
                        "Probe with common attack patterns in query",
                        "Match Server/CDN headers (Cloudflare, Akamai, …)",
                    ],
                ),
            )
            waf_findings = await detect_waf(http, target.base_url)
            await self._save_suite_findings(scan, waf_findings, module="waf_detect")
            await self._save_transactions(http)

    async def _phase_session_context(
        self,
        scan: Scan,
        target: Target,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        auth_roles: list,
    ) -> None:
        await self._event(scan, "session", "Building multi-role session context")

        def _client_factory():
            return ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id)

        ctx = await build_session_context(_client_factory, target.base_url, auth_roles)
        cfg = dict(scan.config)
        cfg["session_context"] = ctx
        scan.config = cfg
        await self.db.commit()
        await self._event(
            scan,
            "session",
            f"Session map: {len(ctx.get('roles', []))} role(s)",
            detail=ctx,
        )

    async def _phase_dir_discovery(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "dir_discovery", 41.0)
        await self._activity(
            scan,
            "phase",
            "Directory discovery started",
            activity_detail(
                module="dir_discovery",
                step="Path brute-force",
                verdict="info",
                reasoning="Try common paths (.env, admin, api, backup) with GET; log status and size.",
                steps=["Load wordlist", "GET each path under base URL", "Flag sensitive 200 responses"],
            ),
            extra={"phase": "dir_discovery"},
        )

        async def on_dir_probe(detail: dict) -> None:
            await self._activity(
                scan,
                "dir_probe",
                detail.get("step", "Path probe"),
                detail,
                level="warning" if detail.get("verdict") == "vulnerable" else "info",
            )

        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            dir_findings = await discover_paths(
                http, target.base_url, max_paths=120, on_probe=on_dir_probe
            )
            await self._save_suite_findings(scan, dir_findings, module="dir_discovery")
            await self._save_transactions(http)
        await self._update_phase(scan, "dir_discovery", 42.0)

    async def _phase_oob(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "oob", 84.0)
        await self._activity(
            scan,
            "phase",
            "OOB blind SSRF/XSS (Interactsh)",
            activity_detail(
                module="oob",
                step="Out-of-band callbacks",
                verdict="info",
                reasoning=(
                    "Подстановка OOB URL в параметры url/redirect и blind XSS в search — "
                    "ожидание callback на Interactsh (~14 с)."
                ),
                steps=["Register OOB session", "Inject collaborator URLs", "Wait for interactions"],
            ),
        )
        endpoints = await self._load_endpoints()
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            oob_findings = await run_oob_phase(http, target.base_url, endpoints)
            for f in oob_findings:
                await self._emit_finding_activity(scan, f, module="oob")
            await self._save_suite_findings(scan, oob_findings, module="oob")
            await self._save_transactions(http)
        await self._update_phase(scan, "oob", 85.0)

    async def _phase_nuclei(self, scan: Scan, target: Target) -> None:
        await self._update_phase(scan, "nuclei", 86.0)
        await self._event(scan, "phase", "Nuclei template scan")
        cfg = app_settings()
        nuclei_findings = await run_nuclei(
            target.base_url,
            severity=cfg.nuclei_severity,
            timeout=cfg.nuclei_timeout_seconds,
        )
        await self._save_suite_findings(scan, nuclei_findings, module="nuclei")
        await self._update_phase(scan, "nuclei", 87.0)

    async def _phase_cross_role_idor(
        self,
        scan: Scan,
        target: Target,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        auth_roles: list,
    ) -> None:
        await self._event(scan, "phase", "Cross-role BOLA testing")
        endpoints = await self._load_endpoints()
        findings = await check_cross_role_idor(
            scope, rate_limiter, target.base_url, endpoints, auth_roles, self.scan_id
        )
        await self._save_suite_findings(scan, findings, module="idor")

    async def _phase_verify_findings(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "verify", 86.0)
        await self._event(scan, "phase", "Re-verifying high-severity fuzz findings")
        result = await self.db.execute(select(Finding).where(Finding.scan_id == self.scan_id))
        stored = list(result.scalars().all())
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            verified = await verify_fuzz_findings(http, stored)
            await self._save_suite_findings(scan, verified, module="fuzz_verify")
            await self._save_transactions(http)
        await self._update_phase(scan, "verify", 88.0)

    async def _phase_crawl(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "crawl", 10.0)
        await self._activity(
            scan,
            "phase",
            "Crawl started",
            activity_detail(
                module="crawl",
                step="Web crawl",
                verdict="info",
                reasoning="Discover forms, APIs, and links from HTML, robots.txt, and sitemap.",
                steps=[
                    "Seed from base URL",
                    "Follow in-scope links (BFS)",
                    "Extract forms and parameters",
                    "Optional JS secret scan on script endpoints",
                ],
                command=f"GET {target.base_url}",
                url=target.base_url,
            ),
            extra={"phase": "crawl"},
        )
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            crawler = WebCrawler(http, target.base_url, stop_check=self._should_stop)

            async def _on_progress(visited: int, _eps: int) -> None:
                await self._flush_crawl_progress(scan, http, crawler)

            crawler.on_progress = _on_progress
            result = await crawler.crawl()
            await self._flush_crawl_progress(scan, http, crawler, force=True)

            js_analyzer = JavaScriptAnalyzer(http, target.base_url)
            for ep in result.endpoints[:20]:
                if "javascript" in (ep.content_type or ""):
                    js_result = await js_analyzer.analyze_url(ep.url)
                    for secret in js_result.secrets:
                        await self._add_finding(
                            scan,
                            title=f"JS secret: {secret['type']}",
                            category="hardcoded-secret",
                            severity=secret.get("severity", "high"),
                            description=f"Found in {ep.url}",
                            evidence=secret,
                        )
                    await self._save_transactions(http, commit=True)

        phases = dict(scan.phases or {})
        phases["crawl"] = {"status": "completed", "percent": 40.0}
        scan.phases = phases
        await self._update_phase(scan, "crawl", 40.0)

    async def _phase_security_suite(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "security", 42.0)
        endpoints = await self._load_endpoints()
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            header_activities = await collect_security_header_activities(
                http, target.base_url
            )
            for act in header_activities:
                await self._activity(
                    scan,
                    "security_check",
                    act.get("step", "Security check"),
                    act,
                    level="warning" if act.get("verdict") == "vulnerable" else "info",
                )

            async def on_security_progress(event_type: str, message: str, detail: dict) -> None:
                activity = merge_detail(
                    activity_detail(
                        module="security",
                        step=message,
                        verdict="info",
                        reasoning=detail.get("reasoning", message),
                    ),
                    detail,
                )
                await self._activity(scan, event_type, message, activity)

            sec_config = {**scan.config, "on_scan_progress": on_security_progress}
            suite_findings = await run_security_phase(
                http, target.base_url, endpoints, sec_config
            )
            await self._save_suite_findings(scan, suite_findings, module="security")
            await self._save_transactions(http)
        await self._update_phase(scan, "security", 55.0)

    async def _phase_active_exploit(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "active", 56.0)
        await self._event(
            scan,
            "phase",
            "Active exploit: login spray, SQLi, uploads, admin paths",
            detail={"phase": "active_exploit"},
        )
        endpoints = await self._load_endpoints()

        async def on_active_progress(event_type: str, message: str, detail: dict) -> None:
            activity = merge_detail(
                activity_detail(
                    module="active",
                    step=message,
                    verdict="info",
                    reasoning=detail.get("reasoning", message),
                ),
                detail,
            )
            await self._activity(scan, event_type, message, activity)

        active_config = {**scan.config, "on_scan_progress": on_active_progress}
        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            active_findings = await run_active_exploit_phase(
                http, target.base_url, endpoints, active_config
            )
            await self._save_suite_findings(scan, active_findings, module="active")
            await self._save_transactions(http)
        await self._event(
            scan,
            "phase",
            f"Active exploit finished ({len(active_findings)} finding(s))",
            detail={"phase": "active_exploit", "count": len(active_findings)},
        )
        await self._update_phase(scan, "active", 62.0)

    async def _save_suite_findings(
        self, scan: Scan, findings: list[ScanFinding], *, module: str = "security"
    ) -> None:
        for sf in findings:
            if self._confirmed_only(scan) and not sf.confirmed:
                continue
            evidence = {**sf.evidence, "confirmed": sf.confirmed}
            title = sf.title
            if sf.confirmed and not title.startswith("[Verified]"):
                title = f"[Verified] {title}"
            await self._add_finding(
                scan,
                title=title,
                category=sf.category,
                severity=sf.severity,
                description=sf.description,
                evidence=evidence,
                reproduction_steps=sf.reproduction_steps,
            )
            await self._emit_finding_activity(scan, sf, module=module)

    async def _phase_secrets(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "secrets", 50.0)
        await self._event(
            scan,
            "phase",
            "Secrets scan: .env/.git paths, API keys, cards in page content",
            detail={"phase": "secrets"},
        )
        async def on_secret_probe(detail: dict) -> None:
            await self._activity(
                scan,
                "secrets_probe",
                detail.get("step", "Secrets probe"),
                detail,
                level="warning" if detail.get("verdict") == "vulnerable" else "info",
            )

        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            scanner = SecretScanner(
                http,
                target.base_url,
                stop_check=self._should_stop,
                on_probe=on_secret_probe,
            )
            findings = await scanner.scan()
            for sf in findings:
                await self._add_finding(
                    scan,
                    title=sf.title,
                    category=sf.category,
                    severity=sf.severity,
                    description=sf.description,
                    evidence=sf.evidence,
                )
            await self._save_transactions(http)
        await self._event(
            scan,
            "phase",
            f"Secrets scan finished ({len(findings)} finding(s))",
            detail={"phase": "secrets", "count": len(findings)},
        )
        await self._update_phase(scan, "secrets", 60.0)

    def _fuzz_progress_callback(
        self, scan: Scan, endpoint_index: int, endpoint_total: int
    ):
        fuzz_start = 65.0
        fuzz_end = 85.0

        async def _cb(detail: dict) -> None:
            ep_frac = endpoint_index / max(endpoint_total, 1)
            param_frac = (detail["param_index"] / max(detail["param_total"], 1)) / max(
                endpoint_total, 1
            )
            pct = fuzz_start + (fuzz_end - fuzz_start) * (ep_frac + param_frac)
            scan.current_phase = "fuzz"
            scan.progress_percent = min(pct, fuzz_end - 0.1)
            phases = dict(scan.phases or {})
            phases["fuzz"] = {"status": "running", "percent": scan.progress_percent}
            scan.phases = phases
            await self.db.commit()
            await self._notify_progress()

            url = detail["url"][:200]
            param = detail.get("parameter", "")
            threat = detail.get("threat_type")
            pi, pt = detail.get("param_index") or 0, detail.get("param_total") or 0
            payloads_n = detail.get("payloads_planned")

            if threat:
                await self._activity(
                    scan,
                    "fuzz",
                    f"Fuzz [{threat}] → `{param}` ({payloads_n or '?'} payloads)",
                    activity_detail(
                        module="fuzz",
                        step=f"Injection test: {threat}",
                        command=f"{detail.get('method', 'GET')} {url}",
                        url=url,
                        verdict="info",
                        reasoning=(
                            f"Проверка «{threat}» в параметре `{param}`: подстановка payload, "
                            "сравнение с baseline (статус, длина, время)."
                        ),
                        result={
                            "threat_type": threat,
                            "parameter": param,
                            "payloads_planned": payloads_n,
                            "endpoint_index": endpoint_index + 1,
                            "endpoint_total": endpoint_total,
                        },
                    ),
                )
            elif pi == 1 or pi == pt or (pi and pi % 5 == 0):
                await self._activity(
                    scan,
                    "fuzz",
                    (
                        f"Fuzz {endpoint_index + 1}/{endpoint_total} — "
                        f"param {pi}/{pt} `{param}`"
                    ),
                    activity_detail(
                        module="fuzz",
                        step=f"Fuzz parameter `{param}`",
                        command=f"Fuzz {detail.get('method', 'GET')} {url}",
                        url=url,
                        verdict="info",
                        reasoning="Перебор всех выбранных типов угроз для этого параметра.",
                        result={
                            "endpoint_index": endpoint_index + 1,
                            "endpoint_total": endpoint_total,
                            "parameter": param,
                            "param_index": pi,
                            "param_total": pt,
                        },
                    ),
                )

        return _cb

    async def _phase_fuzz(
        self,
        scan: Scan,
        target: Target,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        safe_mode: bool,
        payload_types: list[PayloadType] | None = None,
    ) -> None:
        fuzz_start = 65.0
        fuzz_end = 85.0
        max_endpoints = 30

        await self._update_phase(scan, "fuzz", fuzz_start)
        result = await self.db.execute(
            select(Endpoint).where(Endpoint.scan_id == self.scan_id)
        )
        endpoints = list(result.scalars().all()[:max_endpoints])
        total = len(endpoints)

        threat_list = scan.config.get("threat_types") or []
        safe_note = (
            " safe_mode: без SSRF/тяжёлых payload (127.0.0.1, SLEEP, command injection)."
            if safe_mode
            else " full payloads (включая SSRF metadata)."
        )
        await self._activity(
            scan,
            "phase",
            f"Fuzz started — {total} endpoint(s), угрозы: {', '.join(threat_list) or 'all'}",
            activity_detail(
                module="fuzz",
                step="Injection fuzzing",
                verdict="info",
                reasoning=(
                    "Для каждого параметра перебираются выбранные типы угроз (xss, sqli, ssrf, …)."
                    + safe_note
                ),
                result={"endpoints": total, "threat_types": threat_list, "safe_mode": safe_mode},
            ),
            extra={"phase": "fuzz"},
        )

        confirmed_only = self._confirmed_only(scan)
        verify = bool(scan.config.get("fuzz_verify", True))

        async with ScopedHttpClient(scope, rate_limiter, scan_id=self.scan_id) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            fuzzer = FuzzEngine(
                http,
                safe_mode=safe_mode,
                stop_check=self._should_stop,
                verify=verify,
                confirmed_only=confirmed_only,
            )
            for idx, ep in enumerate(endpoints):
                if self._should_stop():
                    break
                fuzzer.on_progress = self._fuzz_progress_callback(scan, idx, total)
                await self._event(
                    scan,
                    "fuzz",
                    f"Fuzz endpoint {idx + 1}/{total}",
                    detail={"index": idx + 1, "total": total, "url": ep.url[:200], "method": ep.method},
                )
                fuzz_results = await fuzzer.fuzz_endpoint(
                    ep.url,
                    ep.method,
                    ep.parameters,
                    ep.forms,
                    payload_types=payload_types,
                )
                for fr in fuzz_results:
                    await self._add_finding(
                        scan,
                        title=f"Fuzz anomaly: {fr.payload_type} in {fr.parameter}",
                        category=fr.payload_type,
                        severity=fr.severity,
                        description=f"Anomalies: {[a['type'] for a in fr.anomalies]}",
                        evidence={
                            "url": fr.url,
                            "parameter": fr.parameter,
                            "payload": fr.payload,
                            "anomalies": fr.anomalies,
                            "confirmed": fr.confirmed,
                            **fr.evidence,
                        },
                        endpoint_id=ep.id,
                        reproduction_steps=[
                            f"{fr.method} {fr.url}",
                            f"Set parameter '{fr.parameter}' to: {fr.payload}",
                        ],
                    )
                pct = fuzz_start + (fuzz_end - fuzz_start) * ((idx + 1) / max(total, 1))
                await self._update_phase(scan, "fuzz", min(pct, fuzz_end - 0.1))
            await self._save_transactions(http)

        await self._event(
            scan,
            "phase",
            "Fuzz completed",
            detail={"phase": "fuzz", "endpoints_tested": total},
        )
        await self._update_phase(scan, "fuzz", fuzz_end)

    async def _phase_browser(self, scan: Scan, scope: ScopeEnforcer, target: Target) -> None:
        await self._update_phase(scan, "browser", 90.0)

        try:
            engine = PlaywrightEngine(scope, self.scan_id)
            browser_results = await engine.interact(target.base_url, max_pages=5)
            dom_findings = await engine.scan_dom_xss(target.base_url)
            for br in browser_results:
                if br.screenshot_path:
                    self.db.add(
                        Screenshot(
                            scan_id=self.scan_id,
                            file_path=br.screenshot_path,
                            caption=f"Browser capture: {br.url}",
                        )
                    )
            for df in dom_findings:
                if self._confirmed_only(scan) and not df.get("confirmed"):
                    continue
                await self._add_finding(
                    scan,
                    title=df.get("title", "DOM XSS indicator"),
                    category="xss",
                    severity=df.get("severity", "high"),
                    description=df.get("description", "Payload reflected in DOM via browser"),
                    evidence=df,
                    reproduction_steps=df.get("reproduction_steps", []),
                )
        except Exception as e:
            logger.warning("browser_phase_failed", error=str(e))

        await self._update_phase(scan, "browser", 95.0)

    async def _add_finding(
        self,
        scan: Scan,
        title: str,
        category: str,
        severity: str,
        description: str,
        evidence: dict,
        endpoint_id: str | None = None,
        reproduction_steps: list | None = None,
    ) -> Finding | None:
        evidence = enrich_evidence(category, evidence)
        fp = finding_fingerprint(category=category, title=title, evidence=evidence)
        if fp in self._finding_keys:
            return None
        self._finding_keys.add(fp)

        sev = SEVERITY_MAP.get(severity.lower(), FindingSeverity.MEDIUM)
        finding = Finding(
            scan_id=self.scan_id,
            endpoint_id=endpoint_id,
            title=title,
            severity=sev,
            category=category,
            cvss_score=CVSS_DEFAULTS.get(category, 5.0),
            description=description,
            evidence=evidence,
            reproduction_steps=reproduction_steps or [],
        )
        self.db.add(finding)
        await self.db.flush()
        await self._notify_progress()

        ev_confirmed = bool((evidence or {}).get("confirmed"))
        sev_str = severity.lower()
        if ev_confirmed and sev_str in ("high", "critical"):
            target_res = await self.db.execute(select(Target).where(Target.id == scan.target_id))
            tgt = target_res.scalar_one_or_none()
            if tgt:
                await notify_finding(
                    scan_id=self.scan_id,
                    target_url=tgt.base_url,
                    title=title,
                    severity=sev_str,
                    description=description,
                    proof=(evidence or {}).get("proof"),
                )
        return finding

    async def _save_transactions(
        self, http: ScopedHttpClient, *, commit: bool = True
    ) -> None:
        new_txs = http.transactions[self._tx_saved :]
        if not new_txs:
            return
        for tx in new_txs:
            self.db.add(
                HttpTransaction(
                    scan_id=self.scan_id,
                    request_method=tx["request_method"],
                    request_url=tx["request_url"],
                    request_headers=tx.get("request_headers", {}),
                    request_body=tx.get("request_body"),
                    response_status=tx.get("response_status"),
                    response_headers=tx.get("response_headers", {}),
                    response_body=tx.get("response_body"),
                    payload_used=tx.get("payload_used"),
                    timing_ms=tx.get("timing_ms"),
                )
            )
        self._tx_saved = len(http.transactions)
        if commit:
            await self.db.commit()
            await self._notify_progress()

    async def _notify_scan_complete(self, scan: Scan, target: Target) -> None:
        from app.notifications.webhook import notify_scan_complete

        result = await self.db.execute(select(Finding).where(Finding.scan_id == self.scan_id))
        findings = list(result.scalars().all())
        critical = sum(1 for f in findings if f.severity.value == "critical")
        high = sum(1 for f in findings if f.severity.value == "high")
        await notify_scan_complete(
            scan_id=self.scan_id,
            target_url=target.base_url,
            status=scan.status.value,
            findings_count=len(findings),
            critical=critical,
            high=high,
        )

    async def _finalize(self, scan: Scan, status: ScanStatus) -> None:
        scan.status = status
        scan.completed_at = datetime.now(timezone.utc)
        if status in (ScanStatus.COMPLETED, ScanStatus.STOPPED):
            scan.progress_percent = 100.0
            phases = dict(scan.phases or {})
            for name, data in phases.items():
                phases[name] = {**data, "status": "completed", "percent": 100.0}
            scan.phases = phases
        await self.db.commit()
        await self._notify_progress()

        if status == ScanStatus.COMPLETED and scan.config.get("generate_pdf_on_complete", True):
            try:
                from app.reports.generator import ReportGenerator

                await ReportGenerator(self.db).generate(self.scan_id, "pdf")
                await self._event(scan, "report", "PDF report generated", detail={"format": "pdf"})
            except Exception as e:
                logger.warning("pdf_auto_generate_failed", error=str(e))
