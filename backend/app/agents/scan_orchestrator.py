"""Main scan orchestration pipeline."""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.rate_limiter import RateLimiter
from app.auth.scope import ScopeEnforcer
from app.browser.playwright_engine import PlaywrightEngine
from app.config import get_settings
from app.fuzzers.engine import FuzzEngine
from app.fuzzers.fuzz_targets import select_fuzz_endpoints
from app.payloads.catalog import PayloadType
from app.logging_config import get_logger
from app.scanners.auth_helper import apply_auth, auth_config_from_scan, ensure_session
from app.scanners.crawler import WebCrawler
from app.scanners.cache_audit import audit_cache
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
from app.knowledge.finding_guidance import (
    attach_guidance_to_evidence,
    human_description_appendix,
)
from app.security.taxonomy import enrich_evidence
from app.scanners.session_context import build_session_context
from app.scanners.oob_scanner import run_oob_phase
from app.scanners.nuclei_runner import run_nuclei
from app.scanners.idor_cross_role import check_cross_role_idor
from app.scanners.authz_playbooks import check_authz_playbooks
from app.scanners.authz_vertical import check_vertical_authz
from app.scanners.openapi_seeds import discover_openapi_seeds
from app.scanners.coverage_gaps import (
    coverage_browser_disabled,
    coverage_missing_second_role,
    coverage_roles_ready,
)
from app.scanners.websocket_tester import test_websocket_endpoints
from app.config import get_settings as app_settings
from app.scanners.active_exploit import run_active_exploit_phase
from app.scanners.dir_discovery import discover_paths
from app.scanners.module_results import (
    browser_result,
    crawl_result,
    credential_brute_result,
    dir_discovery_result,
    findings_summary,
    fuzz_result,
    idor_result,
    infra_result,
    nuclei_result,
    oob_result,
    recon_result,
    secrets_result,
    security_result,
    verify_result,
    waf_result,
)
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
    "source-map-exposure": 7.5,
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
        self._finding_keys: set[str] = set()
        self._finding_by_fp: dict[str, str] = {}
        self._http_verify_tls: bool | None = None
        self._progress_floor: float = 0.0
        self._phase_deadline: float | None = None

    def _http_client(self, scope: ScopeEnforcer, rate_limiter: RateLimiter) -> ScopedHttpClient:
        return ScopedHttpClient(
            scope,
            rate_limiter,
            scan_id=self.scan_id,
            verify_tls=self._http_verify_tls,
        )

    def _skip_fuzz_report(self, fr) -> bool:
        from app.fuzzers.fuzz_targets import is_static_asset_url

        if is_static_asset_url(fr.url) and not fr.confirmed:
            if fr.payload_type in (
                "command_injection",
                "header_injection",
                "open_redirect",
                "ssti",
                "prototype_pollution",
            ):
                return True
        # XSS/injection with only length_anomaly on large HTML is noise
        types = {a.get("type") for a in (fr.anomalies or []) if a.get("type")}
        if not fr.confirmed and types and types <= {"length_anomaly", "status_code"}:
            if fr.payload_type in (
                "xss",
                "sqli",
                "ssti",
                "ssrf",
                "lfi",
                "path_traversal",
                "command_injection",
                "xxe",
                "open_redirect",
            ):
                return True
        return False

    def stop(self) -> None:
        self._stopped = True

    def pause(self) -> None:
        self._paused = True

    def resume(self) -> None:
        self._paused = False

    def _should_stop(self) -> bool:
        return self._stopped or self._phase_budget_exceeded()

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
        # Monotonic progress — never jump backwards (secrets/fuzz ordering used to regress %).
        pct = max(float(self._progress_floor), float(percent))
        self._progress_floor = pct
        scan.current_phase = phase
        scan.progress_percent = pct
        phases = dict(scan.phases or {})
        for name, data in phases.items():
            if name != phase and data.get("status") == "running":
                phases[name] = {**data, "status": "completed", "percent": data.get("percent", pct)}
        phases[phase] = {"status": "running", "percent": pct}
        scan.phases = phases
        await self.db.commit()
        await self._notify_progress()

    def _set_phase_deadline(self, seconds: float | None) -> None:
        import time

        if seconds and seconds > 0:
            self._phase_deadline = time.monotonic() + float(seconds)
        else:
            self._phase_deadline = None

    def _phase_budget_exceeded(self) -> bool:
        import time

        return self._phase_deadline is not None and time.monotonic() >= self._phase_deadline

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

    async def _emit_module_complete(
        self,
        scan: Scan,
        *,
        module: str,
        message: str,
        result: dict,
        step: str | None = None,
        verdict: str = "info",
        reasoning: str = "",
        phase: str | None = None,
    ) -> None:
        """Phase finished — structured result for Live UI (all modules)."""
        await self._activity(
            scan,
            "phase",
            message,
            activity_detail(
                module=module,
                step=step or module.replace("_", " ").title(),
                verdict=verdict,
                reasoning=reasoning,
                result=result,
                result_role="summary",
            ),
            extra={"phase": phase or module, "phase_status": "completed", "result_role": "summary"},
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
        vt = scan.config.get("verify_tls")
        self._http_verify_tls = None if vt is None else bool(vt)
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
            # Fail early when the target cannot be reached. Continuing after a
            # transport error makes later modules report "secure" with no data.
            async with self._http_client(scope, rate_limiter) as http:
                try:
                    await http.get(target.base_url)
                except Exception as exc:
                    error = str(exc)[:500]
                    scan.error_message = (
                        f"Target preflight failed: {error}. "
                        "Check the URL, network access, or HTTP_VERIFY_TLS."
                    )
                    await self._activity(
                        scan,
                        "transport",
                        "Target is unreachable",
                        activity_detail(
                            module="transport",
                            step="Target preflight",
                            command=f"GET {target.base_url}",
                            url=target.base_url,
                            verdict="inconclusive",
                            reasoning=scan.error_message,
                            response_summary=(
                                "TLS verification is enabled"
                                if http.verify_tls
                                else "TLS verification is disabled"
                            ),
                            result={
                                "kind": "transport",
                                "reachable": False,
                                "verify_tls": http.verify_tls,
                                "error_type": type(exc).__name__,
                            },
                            result_role="diagnostic",
                        ),
                        level="error",
                        extra={"phase": "preflight", "coverage_blocked": True},
                    )
                    await self._finalize(scan, ScanStatus.ERROR)
                    return

            if self._cfg(scan, "enable_recon") and self._phase_ok(scan, "recon"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_recon(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_infra") and self._phase_ok(scan, "infra_tools"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_infra(scan, target)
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

            if self._cfg(scan, "enable_cache_audit") and self._phase_ok(scan, "cache_audit"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_cache_audit(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            auth_roles = scan.config.get("auth_roles") or []
            if auth_roles:
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_session_context(scan, target, scope, rate_limiter, auth_roles)
                if len(auth_roles) >= 2:
                    await self._save_suite_findings(
                        scan, [coverage_roles_ready(len(auth_roles))], module="coverage"
                    )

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

            if self._cfg(scan, "enable_credential_brute") and self._phase_ok(scan, "auth_session"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_credential_brute(scan, target, scope, rate_limiter, safe_mode)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_active") and self._phase_ok(scan, "active_exploit"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                active_budget = float(
                    scan.config.get("active_max_seconds")
                    or app_settings().active_phase_max_seconds
                )
                self._set_phase_deadline(active_budget)
                await self._activity(
                    scan,
                    "phase",
                    f"Active exploit started (budget {int(active_budget)}s)",
                    activity_detail(
                        module="active",
                        step="Active probes",
                        verdict="info",
                        reasoning=f"Timebox {int(active_budget)}s so later modules (Nuclei/fuzz) still run.",
                    ),
                )
                try:
                    await self._phase_active_exploit(scan, target, scope, rate_limiter)
                finally:
                    budget_hit = self._phase_budget_exceeded() and not self._stopped
                    self._set_phase_deadline(None)
                if budget_hit:
                    await self._event(
                        scan,
                        "phase",
                        "Active phase time budget exhausted — continuing pipeline",
                        level="warning",
                    )
                if self._stopped:
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_secrets") and self._phase_ok(scan, "secrets"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                secrets_budget = float(
                    scan.config.get("secrets_max_seconds")
                    or app_settings().secrets_phase_max_seconds
                )
                self._set_phase_deadline(secrets_budget)
                try:
                    await self._phase_secrets(scan, target, scope, rate_limiter)
                finally:
                    self._set_phase_deadline(None)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            # Nuclei early (default): templates before long fuzz so they are not starved
            nuclei_early = bool(
                scan.config.get("nuclei_early", app_settings().nuclei_early_default)
            )
            if (
                nuclei_early
                and self._cfg(scan, "enable_nuclei", app_settings().enable_nuclei_default)
                and self._phase_ok(scan, "nuclei")
            ):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_nuclei(scan, target)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_oob", app_settings().enable_oob_default) and self._phase_ok(scan, "oob"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_oob(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_fuzz") and self._phase_ok(scan, "injection"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                fuzz_budget = float(
                    scan.config.get("fuzz_max_seconds") or app_settings().fuzz_phase_max_seconds
                )
                self._set_phase_deadline(fuzz_budget)
                await self._activity(
                    scan,
                    "phase",
                    f"Fuzz started (budget {int(fuzz_budget)}s)",
                    activity_detail(
                        module="fuzz",
                        step="Injection fuzzing",
                        verdict="info",
                        reasoning=(
                            f"Жёсткий лимит {int(fuzz_budget)}s. "
                            "Если медленно — смотрите payload N/M и параметр в Live."
                        ),
                    ),
                )
                try:
                    await self._phase_fuzz(
                        scan, target, scope, rate_limiter, safe_mode, payload_types
                    )
                finally:
                    budget_hit = self._phase_budget_exceeded() and not self._stopped
                    self._set_phase_deadline(None)
                if budget_hit:
                    await self._event(
                        scan,
                        "phase",
                        "Fuzz time budget exhausted — skipping remaining payloads",
                        level="warning",
                    )
                if self._stopped:
                    return await self._finalize(scan, ScanStatus.STOPPED)

            if self._cfg(scan, "enable_fuzz_verify", True) and self._phase_ok(scan, "fuzz_verify"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_verify_findings(scan, target, scope, rate_limiter)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            # Late nuclei only if early was disabled
            if (
                not nuclei_early
                and self._cfg(scan, "enable_nuclei", app_settings().enable_nuclei_default)
                and self._phase_ok(scan, "nuclei")
            ):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_nuclei(scan, target)
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)

            auth_roles = scan.config.get("auth_roles") or []
            logic_threats = scan.config.get("logic_threats") or []
            idor_wanted = self._phase_ok(scan, "idor") or "idor" in logic_threats
            # Auto-run when ≥2 roles present; otherwise emit coverage gap if IDOR was requested
            if len(auth_roles) >= 2:
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_cross_role_idor(
                    scan, target, scope, rate_limiter, auth_roles
                )
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_authz_playbooks(
                    scan, target, scope, rate_limiter, auth_roles
                )
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_authz_vertical(
                    scan, target, scope, rate_limiter, auth_roles
                )
                if self._should_stop():
                    return await self._finalize(scan, ScanStatus.STOPPED)
            elif idor_wanted:
                await self._save_suite_findings(
                    scan,
                    [coverage_missing_second_role(idor_threat="idor" in logic_threats)],
                    module="coverage",
                )
                await self._activity(
                    scan,
                    "phase",
                    "AuthZ/IDOR skipped — нужна вторая роль (auth_roles ≥ 2)",
                    activity_detail(
                        module="idor",
                        step="Coverage gap",
                        verdict="inconclusive",
                        reasoning=(
                            "Cross-role IDOR и AuthZ playbooks требуют двух аккаунтов. "
                            "New Scan → Advanced → Second role."
                        ),
                    ),
                    extra={"phase": "idor", "coverage_gap": "multi_role"},
                )

            if self._cfg(scan, "enable_browser", False) and self._phase_ok(scan, "browser"):
                if await self._phase_gate(scan):
                    return await self._finalize(scan, ScanStatus.STOPPED)
                await self._phase_browser(scan, scope, target, rate_limiter)
            elif not self._cfg(scan, "enable_browser", False) and (
                self._phase_ok(scan, "browser")
                or "xss" in (scan.config.get("threat_types") or [])
            ):
                await self._save_suite_findings(
                    scan, [coverage_browser_disabled()], module="coverage"
                )

            coverage = await self._attach_coverage(scan)
            await self._event(
                scan,
                "complete",
                coverage.get("summary") or "Scan pipeline finished",
                level="info",
                detail={
                    "coverage": {
                        "score": coverage.get("score"),
                        "gaps": coverage.get("gaps"),
                        "checked_count": len(coverage.get("checked") or []),
                        "summary": coverage.get("summary"),
                    },
                    "coverage_map": (scan.config or {}).get("coverage_map"),
                },
            )
            await self._finalize(scan, ScanStatus.COMPLETED)
            await self._notify_scan_complete(scan, target)
            await self._maybe_record_smb_monitor(scan)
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
        async with self._http_client(scope, rate_limiter) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            recon_findings, extra_urls = await run_recon(http, target.base_url, domain)
            await self._save_suite_findings(scan, recon_findings, module="recon")
            for u in extra_urls[:5]:
                await self._event(scan, "recon", f"Discovered host: {u}", detail={"url": u})
            await self._emit_module_complete(
                scan,
                module="recon",
                message="Reconnaissance завершён",
                reasoning="Собраны поддомены (crt.sh), отпечаток стека и дополнительные хосты в scope.",
                result=recon_result(
                    recon_findings,
                    extra_urls,
                    base_url=target.base_url,
                    domain=domain,
                ),
                phase="recon",
            )
            await self._save_transactions(http)
        await self._update_phase(scan, "recon", 8.0)

    async def _phase_infra(self, scan: Scan, target: Target) -> None:
        from app.infra import recon_tools
        from app.knowledge.infra_playbooks import load_infra_playbooks

        await self._update_phase(scan, "infra_tools", 7.0)
        host = parse_domain(target.base_url)
        await self._activity(
            scan,
            "phase",
            "Infra tools (Kali sandbox)",
            activity_detail(
                module="infra",
                step="Infra tools",
                verdict="info",
                reasoning=(
                    "Nmap service scan and Metasploit auxiliary modules in isolated Kali container. "
                    "AD/cloud/mobile follow-ups from Vault playbooks."
                ),
                steps=[
                    "nmap -sV -sC on target host",
                    "msfconsole auxiliary/http scanners (no exploit auto-run)",
                    "Surface AD / cloud / mobile manual commands from knowledge base",
                ],
                command=f"nmap -sV {host}",
                url=target.base_url,
            ),
            extra={"phase": "infra_tools"},
        )
        from app.infra.activity import infra_tool_activity

        nmap_res = await recon_tools.nmap_scan(target.base_url)
        await self._activity(
            scan,
            "infra",
            "Nmap — результат",
            infra_tool_activity(
                tool="nmap",
                command=nmap_res.get("command") or f"nmap -sV {host}",
                result=nmap_res,
                step="Nmap service scan",
            ),
            extra={"phase": "infra_tools"},
        )
        if self._should_stop():
            return
        msf_res = await recon_tools.msf_auxiliary_http(target.base_url)
        await self._activity(
            scan,
            "infra",
            "Metasploit auxiliary — результат",
            infra_tool_activity(
                tool="metasploit",
                command=msf_res.get("command") or "msfconsole auxiliary/http",
                result=msf_res,
                step="Metasploit HTTP aux scanners",
            ),
            extra={"phase": "infra_tools"},
        )
        domains = load_infra_playbooks().get("domains") or []
        if domains:
            await self._activity(
                scan,
                "infra_playbooks",
                "AD / cloud / mobile playbooks loaded",
                activity_detail(
                    module="infra",
                    step="Playbooks",
                    verdict="info",
                    reasoning="Manual follow-up domains from Vault-derived infra_playbooks.json",
                    steps=[d.get("title", d.get("id", "")) for d in domains[:6]],
                ),
                extra={"domains": [d.get("id") for d in domains]},
            )
        await self._emit_module_complete(
            scan,
            module="infra",
            message="Infra tools завершён",
            reasoning="Nmap + Metasploit aux в sandbox; playbooks для ручного AD/cloud/mobile.",
            result=infra_result(
                nmap_exit=nmap_res.get("exit_code"),
                msf_exit=msf_res.get("exit_code"),
                nmap_ok=nmap_res.get("exit_code") in (None, 0) and not nmap_res.get("error"),
                msf_ok=msf_res.get("exit_code") in (None, 0) and not msf_res.get("error"),
                playbooks_domains=len(domains),
            ),
            phase="infra_tools",
        )
        await self._update_phase(scan, "infra_tools", 9.0)

    async def _phase_waf(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "waf", 9.0)
        async with self._http_client(scope, rate_limiter) as http:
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
            await self._emit_module_complete(
                scan,
                module="waf_detect",
                message="WAF/CDN detection завершён",
                # info — не «Защищено»: отсутствие WAF ≠ защищённый сайт
                verdict="info",
                reasoning=(
                    "Обнаружены сигнатуры WAF/CDN в baseline/probe — учитывайте при fuzz."
                    if waf_findings
                    else "Явных сигнатур WAF/CDN нет. Это не означает «сайт защищён» — "
                    "только что периметральный фильтр по сигнатурам не опознан."
                ),
                result=waf_result(waf_findings),
                phase="waf",
            )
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
            return self._http_client(scope, rate_limiter)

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

        dir_probe_count = 0

        async def on_dir_attempt(_word: str) -> None:
            nonlocal dir_probe_count
            dir_probe_count += 1

        async with self._http_client(scope, rate_limiter) as http:
            dir_findings = await discover_paths(
                http,
                target.base_url,
                max_paths=120,
                on_probe=on_dir_probe,
                on_attempt=on_dir_attempt,
            )
            await self._save_suite_findings(scan, dir_findings, module="dir_discovery")
            await self._emit_module_complete(
                scan,
                module="dir_discovery",
                message="Directory discovery завершён",
                verdict="vulnerable"
                if any(f.severity in ("high", "critical") for f in dir_findings)
                else "info",
                reasoning="Перебор типовых путей завершён; ниже — ответы не-404 и чувствительные URL.",
                result=dir_discovery_result(dir_findings, paths_probed=dir_probe_count),
                phase="dir_discovery",
            )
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
        async with self._http_client(scope, rate_limiter) as http:
            oob_findings = await run_oob_phase(http, target.base_url, endpoints)
            await self._save_suite_findings(scan, oob_findings, module="oob")
            await self._save_transactions(http)
        reportable_findings = [f for f in oob_findings if not f.diagnostic]
        diagnostic_count = len(oob_findings) - len(reportable_findings)
        await self._emit_module_complete(
            scan,
            module="oob",
            message="OOB blind testing завершён",
            reasoning="Ожидание callback на Interactsh для blind SSRF/XSS.",
            result=oob_result(
                reportable_findings,
                diagnostics_count=diagnostic_count,
            ),
            verdict=(
                "vulnerable"
                if reportable_findings
                else "inconclusive"
                if diagnostic_count
                else "secure"
            ),
            phase="oob",
        )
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
        await self._emit_module_complete(
            scan,
            module="nuclei",
            message="Nuclei завершён",
            reasoning=f"Шаблоны Nuclei, severity ≥ {cfg.nuclei_severity}.",
            result=nuclei_result(nuclei_findings),
            verdict="vulnerable" if nuclei_findings else "secure",
            phase="nuclei",
        )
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
        await self._emit_module_complete(
            scan,
            module="idor",
            message="Cross-role IDOR/BOLA завершён",
            reasoning="Сравнение доступа к объектам под разными ролями из session_context.",
            result=idor_result(findings, endpoints_checked=len(endpoints)),
            verdict="vulnerable" if findings else "secure",
            phase="idor",
        )

    async def _phase_authz_playbooks(
        self,
        scan: Scan,
        target: Target,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        auth_roles: list,
    ) -> None:
        await self._event(scan, "phase", "AuthZ playbooks (A→B object replay)")
        endpoints = await self._load_endpoints()
        findings = await check_authz_playbooks(
            scope, rate_limiter, target.base_url, endpoints, auth_roles, self.scan_id
        )
        await self._save_suite_findings(scan, findings, module="authz")
        await self._emit_module_complete(
            scan,
            module="authz",
            message="AuthZ playbooks завершены",
            reasoning=(
                "Роль A собирает object IDs; роль B повторяет /api/users/{id} и соседние ID."
            ),
            result=idor_result(findings, endpoints_checked=len(endpoints)),
            verdict="vulnerable" if findings else "secure",
            phase="authz",
        )

    async def _phase_authz_vertical(
        self,
        scan: Scan,
        target: Target,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        auth_roles: list,
    ) -> None:
        await self._event(scan, "phase", "Vertical AuthZ (low role → admin paths)")
        findings = await check_vertical_authz(
            scope, rate_limiter, target.base_url, auth_roles, self.scan_id
        )
        await self._save_suite_findings(scan, findings, module="authz")
        from app.scanners.authz_vertical import ADMIN_PATHS

        await self._emit_module_complete(
            scan,
            module="authz_vertical",
            message="Vertical AuthZ завершён",
            reasoning="Низкопривилегированная роль против /admin, /wp-admin, /management.",
            result=idor_result(findings, endpoints_checked=len(ADMIN_PATHS)),
            verdict="vulnerable" if findings else "secure",
            phase="authz",
        )

    async def _phase_verify_findings(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "verify", 86.0)
        await self._event(scan, "phase", "Re-verifying high-severity fuzz findings")
        result = await self.db.execute(select(Finding).where(Finding.scan_id == self.scan_id))
        stored = list(result.scalars().all())
        async with self._http_client(scope, rate_limiter) as http:
            verified = await verify_fuzz_findings(http, stored)
            await self._save_suite_findings(scan, verified, module="fuzz_verify")
            await self._save_transactions(http)
        await self._emit_module_complete(
            scan,
            module="fuzz_verify",
            message="Fuzz verify завершён",
            reasoning="Повторная проверка high/critical находок fuzz.",
            result=verify_result(verified, retested=len(stored)),
            verdict="vulnerable" if verified else "secure",
            phase="verify",
        )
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
        async with self._http_client(scope, rate_limiter) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            # OpenAPI / Swagger seeds expand API surface for later fuzz/AuthZ.
            openapi_seeds = await discover_openapi_seeds(http, target.base_url)
            if openapi_seeds:
                await self._activity(
                    scan,
                    "crawl",
                    f"OpenAPI seeds: {len(openapi_seeds)} path(s)",
                    activity_detail(
                        module="crawl",
                        step="OpenAPI import",
                        verdict="info",
                        reasoning="Найден OpenAPI/Swagger — пути добавлены в crawl seeds.",
                    ),
                )
                for seed in openapi_seeds[:40]:
                    self.db.add(
                        Endpoint(
                            scan_id=self.scan_id,
                            url=seed["url"],
                            method=seed.get("method") or "GET",
                            parameters=seed.get("parameters") or {},
                            forms=seed.get("forms") or [],
                        )
                    )
                await self.db.commit()
            from urllib.parse import urljoin

            raw_seeds = list(
                (scan.config or {}).get("crawl_seed_urls")
                or (scan.config or {}).get("retest_urls")
                or []
            )
            extra_seeds: list[str] = []
            for s in raw_seeds:
                if not s:
                    continue
                u = str(s)
                if u.startswith("http://") or u.startswith("https://"):
                    extra_seeds.append(u)
                else:
                    extra_seeds.append(urljoin(target.base_url.rstrip("/") + "/", u.lstrip("/")))
            for seed in openapi_seeds[:20]:
                u = seed.get("url")
                if u and u not in extra_seeds:
                    extra_seeds.append(u)
            crawler = WebCrawler(
                http,
                target.base_url,
                stop_check=self._should_stop,
                extra_seeds=extra_seeds or None,
                max_pages=int(
                    (scan.config or {}).get("max_pages_per_scan")
                    or app_settings().max_pages_per_scan
                ),
            )

            async def _on_progress(visited: int, _eps: int) -> None:
                await self._flush_crawl_progress(scan, http, crawler)

            crawler.on_progress = _on_progress
            result = await crawler.crawl()
            await self._flush_crawl_progress(scan, http, crawler, force=True)

            js_analyzer = JavaScriptAnalyzer(http, target.base_url)
            for ep in result.endpoints[:20]:
                if "javascript" in (ep.content_type or ""):
                    js_result = await js_analyzer.analyze_url(ep.url)
                    for secret in [*js_result.secrets, *js_result.hidden_secrets]:
                        await self._add_finding(
                            scan,
                            title=f"JS secret: {secret['type']}",
                            category="hardcoded-secret",
                            severity=secret.get("severity", "high"),
                            description=f"Found in {ep.url}",
                            evidence=secret,
                        )
                    for source_map in js_result.source_map_details:
                        await self._add_finding(
                            scan,
                            title="Production JavaScript source map exposed",
                            category="source-map-exposure",
                            severity="high" if source_map.get("embedded_sources") else "medium",
                            description=(
                                f"Source map is publicly reachable from {ep.url}; "
                                "it may reveal original source paths and source code."
                            ),
                            evidence={
                                "url": source_map.get("url"),
                                "script_url": ep.url,
                                **source_map,
                            },
                        )
                    await self._save_transactions(http, commit=True)

        forms_n = sum(len(ep.forms or []) for ep in result.endpoints)
        params_n = sum(len(ep.parameters or []) for ep in result.endpoints)
        crawled_urls = [
            ep.url
            for ep in result.endpoints
            if ep.discovered_via in ("crawler", "js-route", "upload-form", "graphql-probe")
        ]
        graphql_confirmed = [ep.url for ep in result.endpoints if ep.discovered_via == "graphql-probe"]
        await self._emit_module_complete(
            scan,
            module="crawl",
            message="Crawl завершён",
            reasoning="Обход ссылок, robots/sitemap и извлечение форм для последующего fuzz.",
            result=crawl_result(
                pages_visited=len(crawler.visited),
                endpoints_count=len(result.endpoints),
                forms_count=forms_n,
                parameters_count=params_n,
                sample_urls=crawled_urls,
                graphql_paths_probed=crawler.graphql_paths_probed,
                graphql_paths_confirmed=crawler.graphql_paths_confirmed,
                graphql_confirmed_urls=graphql_confirmed,
            ),
            phase="crawl",
        )
        phases = dict(scan.phases or {})
        phases["crawl"] = {"status": "completed", "percent": 40.0}
        scan.phases = phases
        await self._update_phase(scan, "crawl", 40.0)

    async def _phase_cache_audit(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "cache_audit", 40.5)
        await self._activity(
            scan,
            "phase",
            "Cache audit started",
            activity_detail(
                module="cache_audit",
                step="Safe cache/CDN replay",
                verdict="info",
                reasoning=(
                    "Проверяем cache-заголовки и replay с уникальным harmless-параметром. "
                    "Poisoning/deception по умолчанию не выполняются."
                ),
                steps=["Inspect cache headers", "Check private/cacheable responses", "Safe replay"],
            ),
            extra={"phase": "cache_audit"},
        )
        endpoints = await self._load_endpoints()
        async with self._http_client(scope, rate_limiter) as http:
            findings, result = await audit_cache(
                http,
                target.base_url,
                endpoints,
                safe_mode=bool(scan.config.get("safe_mode", True)),
            )
            for finding in findings:
                await self._emit_finding_activity(scan, finding, module="cache_audit")
            await self._save_suite_findings(scan, findings, module="cache_audit")
            await self._save_transactions(http)
        await self._emit_module_complete(
            scan,
            module="cache_audit",
            message=f"Cache audit завершён ({len(findings)} finding(s))",
            reasoning="Пассивная проверка cache-заголовков и безопасный replay.",
            result=result,
            verdict="vulnerable" if findings else "info",
            phase="cache_audit",
        )
        await self._update_phase(scan, "cache_audit", 41.0)

    async def _phase_security_suite(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "security", 42.0)
        await self._activity(
            scan,
            "phase",
            "Security & policy checks started",
            activity_detail(
                module="security",
                step="Security suite",
                verdict="info",
                reasoning="Заголовки, cookies, CORS, CSRF, TLS и политики без injection.",
                steps=[
                    "Security headers audit",
                    "CORS / cookie flags",
                    "API policy checks on discovered endpoints",
                ],
                command=f"GET {target.base_url}",
                url=target.base_url,
            ),
            extra={"phase": "security"},
        )
        endpoints = await self._load_endpoints()
        async with self._http_client(scope, rate_limiter) as http:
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
            header_issues = sum(
                1 for a in header_activities if a.get("verdict") == "vulnerable"
            )
            await self._emit_module_complete(
                scan,
                module="security",
                message="Security & policy завершён",
                reasoning="Конфигурационные проверки без активного exploitation.",
                result=security_result(
                    suite_findings,
                    header_checks=len(header_activities),
                    header_issues=header_issues,
                ),
                verdict="vulnerable"
                if header_issues or any(
                    f.severity in ("high", "critical") for f in suite_findings
                )
                else "secure",
                phase="security",
            )
        await self._update_phase(scan, "security", 55.0)

    async def _phase_credential_brute(
        self,
        scan: Scan,
        target: Target,
        scope: ScopeEnforcer,
        rate_limiter: RateLimiter,
        safe_mode: bool,
    ) -> None:
        from app.scanners.login_attacker import attack_login_forms

        await self._update_phase(scan, "credential_brute", 54.0)
        wl_mode = scan.config.get("credential_wordlist_mode") or (
            "full"
            if scan.config.get("credential_full_wordlist")
            else get_settings().credential_wordlist_mode_default
        )
        full_wl = wl_mode == "full" and (
            scan.config.get("credential_full_wordlist")
            if scan.config.get("credential_full_wordlist") is not None
            else (not safe_mode and get_settings().credential_full_wordlist_default)
        )
        wl_label = (
            "полный passwords.txt (~10k)"
            if wl_mode == "full" and full_wl
            else (
                "топ-500 (passwords-top500.txt)"
                if wl_mode == "top500"
                else f"{wl_mode} + safe_mode (лимит попыток)"
            )
        )
        await self._activity(
            scan,
            "phase",
            "Credential brute: login spray (user.txt × passwords.txt)",
            activity_detail(
                module="credential_brute",
                step="Login brute-force",
                verdict="info",
                reasoning=(
                    "Перебор логин/пароль по формам входа. "
                    f"Словарь: {wl_label}. "
                    "Отдельный модуль — можно включить без SQLi/upload."
                ),
            ),
            extra={
                "phase": "auth_session",
                "credential_full_wordlist": full_wl,
                "credential_wordlist_mode": wl_mode,
            },
        )
        endpoints = await self._load_endpoints()

        async def on_cb(event_type: str, message: str, detail: dict) -> None:
            attempt = detail.get("attempt")
            total = detail.get("total")
            if attempt and total:
                try:
                    pct = 54.0 + (float(attempt) / float(total)) * 1.8
                    scan.progress_percent = min(pct, 55.9)
                    await self.db.commit()
                    await self._notify_progress()
                except (TypeError, ValueError):
                    pass
            cmd = detail.get("command")
            resp = detail.get("response_summary")
            activity = merge_detail(
                activity_detail(
                    module="credential_brute",
                    step=message,
                    verdict="info",
                    reasoning=detail.get("reasoning", message),
                    command=cmd if isinstance(cmd, str) else None,
                    response_summary=resp if isinstance(resp, str) else None,
                    url=detail.get("form_url"),
                ),
                {k: v for k, v in detail.items() if k not in ("command", "response_summary", "reasoning")},
            )
            await self._activity(scan, event_type, message, activity)

        brute_config = {
            **scan.config,
            "on_scan_progress": on_cb,
            "credential_full_wordlist": full_wl,
            "credential_wordlist_mode": wl_mode,
            "enable_credential_brute": True,
        }
        async with self._http_client(scope, rate_limiter) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            findings = await attack_login_forms(
                http, target.base_url, endpoints, safe_mode=safe_mode, config=brute_config
            )
            await self._save_suite_findings(scan, findings, module="credential_brute")
            await self._save_transactions(http)
        forms_n = sum(1 for ep in endpoints if getattr(ep, "forms", None))
        await self._emit_module_complete(
            scan,
            module="credential_brute",
            message=f"Credential brute завершён ({len(findings)} finding(s))",
            reasoning=f"Перебор логинов завершён. Словарь: {wl_label}.",
            result=credential_brute_result(
                findings,
                wordlist_label=wl_label,
                forms_tested=forms_n,
            ),
            verdict="vulnerable" if findings else "secure",
            phase="auth_session",
        )
        await self._update_phase(scan, "credential_brute", 56.0)

    async def _phase_active_exploit(
        self, scan: Scan, target: Target, scope: ScopeEnforcer, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "active", 56.0)
        await self._activity(
            scan,
            "phase",
            "Active exploit started",
            activity_detail(
                module="active",
                step="Active exploitation",
                verdict="info",
                reasoning="SQLi, upload, DB panels, auth bypass — без перебора паролей.",
                steps=[
                    "Active SQLi with confirmation",
                    "Dangerous upload endpoints",
                    "Database admin panels exposure",
                ],
            ),
            extra={"phase": "active_exploit"},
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

        active_config = {
            **scan.config,
            "on_scan_progress": on_active_progress,
            "stop_check": self._should_stop,
        }
        async with self._http_client(scope, rate_limiter) as http:
            auth_cfg = auth_config_from_scan(scan.config)
            await apply_auth(http, auth_cfg, target.base_url)
            await ensure_session(http, auth_cfg, target.base_url)
            active_findings = await run_active_exploit_phase(
                http, target.base_url, endpoints, active_config
            )
            await self._save_suite_findings(scan, active_findings, module="active")
            await self._save_transactions(http)
        await self._emit_module_complete(
            scan,
            module="active",
            message=f"Active exploit завершён ({len(active_findings)} finding(s))",
            reasoning="Активные проверки с подтверждением на найденных точках входа.",
            result=findings_summary(
                "active",
                active_findings,
                note_ru="Injection, upload и обходы без credential spray.",
            ),
            verdict="vulnerable" if active_findings else "secure",
            phase="active_exploit",
        )
        await self._update_phase(scan, "active", 62.0)

    async def _save_suite_findings(
        self, scan: Scan, findings: list[ScanFinding], *, module: str = "security"
    ) -> None:
        for sf in findings:
            if getattr(sf, "diagnostic", False):
                detail = activity_from_finding(sf, module=module)
                detail["verdict"] = "info"
                detail["result_role"] = "diagnostic"
                await self._activity(
                    scan,
                    "diagnostic",
                    sf.title,
                    detail,
                    level="warning",
                    extra={"diagnostic": True},
                )
                continue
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
        await self._update_phase(scan, "secrets", max(58.0, self._progress_floor))
        from app.payloads.wordlist_loader import load_admin_paths, load_sensitive_paths

        paths_probed = len(load_sensitive_paths()) + len(load_admin_paths())
        await self._activity(
            scan,
            "phase",
            "Secrets scan started",
            activity_detail(
                module="secrets",
                step="Secrets discovery",
                verdict="info",
                reasoning="Типовые пути утечек и паттерны секретов в HTML/JS.",
                steps=[
                    f"Probe ~{paths_probed} sensitive/admin paths",
                    "Scan page content for API keys and tokens",
                ],
            ),
            extra={"phase": "secrets"},
        )
        async def on_secret_probe(detail: dict) -> None:
            await self._activity(
                scan,
                "secrets_probe",
                detail.get("step", "Secrets probe"),
                detail,
                level="warning" if detail.get("verdict") == "vulnerable" else "info",
            )

        async with self._http_client(scope, rate_limiter) as http:
            scanner = SecretScanner(
                http,
                target.base_url,
                stop_check=self._should_stop,
                on_probe=on_secret_probe,
            )
            findings = await scanner.scan()
            # SAST-lite: weak password hashing / DIY crypto in reachable JS & configs
            from app.scanners.crypto_sast_lite import check_crypto_sast_lite
            from app.scanners.js_analyzer import JavaScriptAnalyzer

            extra_texts: list[tuple[str, str]] = []
            try:
                js = JavaScriptAnalyzer(http, target.base_url)
                eps = await self._load_endpoints()
                for ep in eps[:15]:
                    u = getattr(ep, "url", "") or ""
                    if ".js" not in u.lower():
                        continue
                    jr = await js.analyze_url(u)
                    for sm in jr.source_map_details:
                        for name, src in sm.get("embedded_texts") or []:
                            extra_texts.append((f"{sm.get('url')}::{name}", src))
            except Exception:
                pass
            crypto_findings = await check_crypto_sast_lite(
                http, target.base_url, await self._load_endpoints(), extra_texts=extra_texts
            )
            findings = list(findings) + list(crypto_findings)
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
        await self._emit_module_complete(
            scan,
            module="secrets",
            message=f"Secrets scan завершён ({len(findings)} finding(s))",
            reasoning="Проверка .env, .git, backup, секретов и crypto/password SAST-lite по доступным артефактам.",
            result=secrets_result(findings, paths_probed=paths_probed),
            verdict="vulnerable" if findings else "secure",
            phase="secrets",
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
            pct = max(self._progress_floor, min(pct, fuzz_end - 0.1))
            self._progress_floor = pct
            scan.current_phase = "fuzz"
            scan.progress_percent = pct
            phases = dict(scan.phases or {})
            phases["fuzz"] = {"status": "running", "percent": pct}
            scan.phases = phases
            await self.db.commit()
            await self._notify_progress()

            url = detail["url"][:200]
            param = detail.get("parameter", "")
            threat = detail.get("threat_type")
            pi, pt = detail.get("param_index") or 0, detail.get("param_total") or 0
            payloads_n = detail.get("payloads_planned")

            if threat:
                pay_i = detail.get("payload_index")
                pay_t = detail.get("payloads_total") or payloads_n
                cur_pay = detail.get("current_payload")
                pay_desc = detail.get("payload_description")
                msg = f"Fuzz [{threat}] → параметр `{param}`"
                if pay_i and pay_t:
                    msg += f" · payload {pay_i}/{pay_t}"
                    # Rough ETA for this param at ~2 rps
                    remaining = max(int(pay_t) - int(pay_i), 0)
                    eta_s = int(remaining / max(settings.default_rate_limit_rps, 0.5))
                    if eta_s >= 30:
                        msg += f" · ETA ~{eta_s}s for this param"
                if detail.get("anomaly"):
                    msg += " · аномалия"
                reason = (
                    f"В параметр `{param}` подставляется payload типа «{threat}» "
                    f"({pay_desc or 'словарь'}). Сравнение ответа с baseline. "
                    f"Endpoint {endpoint_index + 1}/{endpoint_total}."
                )
                if cur_pay:
                    preview = str(cur_pay)[:120].replace("\n", " ")
                    reason += f" Сейчас: `{preview}`"
                await self._activity(
                    scan,
                    "fuzz",
                    msg,
                    activity_detail(
                        module="fuzz",
                        step=f"Injection: {threat} → `{param}`",
                        command=detail.get("request_preview")
                        or f"{detail.get('method', 'GET')} {url}",
                        url=url,
                        verdict="vulnerable" if detail.get("anomaly") else "info",
                        reasoning=reason,
                        request_summary=detail.get("request_preview"),
                        result={
                            "kind": "fuzz",
                            "threat_type": threat,
                            "parameter": param,
                            "payloads_planned": payloads_n,
                            "payload_index": pay_i,
                            "payloads_total": pay_t,
                            "current_payload": cur_pay,
                            "payload_description": pay_desc,
                            "request_preview": detail.get("request_preview"),
                            "endpoint_index": endpoint_index + 1,
                            "endpoint_total": endpoint_total,
                            "param_index": detail.get("param_index"),
                            "param_total": detail.get("param_total"),
                            "anomaly": detail.get("anomaly"),
                            "anomaly_types": detail.get("anomaly_types"),
                        },
                        result_role="progress",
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
                            "kind": "fuzz",
                            "endpoint_index": endpoint_index + 1,
                            "endpoint_total": endpoint_total,
                            "parameter": param,
                            "param_index": pi,
                            "param_total": pt,
                        },
                        result_role="progress",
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
        fuzz_start = max(65.0, self._progress_floor)
        fuzz_end = 85.0
        max_endpoints = int(scan.config.get("fuzz_max_endpoints") or 30)
        max_payloads = scan.config.get("max_fuzz_payloads_per_param")
        if max_payloads is None and scan.config.get("scan_profile") == "balanced":
            max_payloads = app_settings().max_fuzz_payloads_balanced
        if max_payloads is not None:
            max_payloads = int(max_payloads)

        await self._update_phase(scan, "fuzz", fuzz_start)
        result = await self.db.execute(
            select(Endpoint).where(Endpoint.scan_id == self.scan_id)
        )
        endpoints = select_fuzz_endpoints(list(result.scalars().all()), max_endpoints)
        total = len(endpoints)

        threat_list = scan.config.get("threat_types") or []
        safe_note = (
            " safe_mode: без SSRF/тяжёлых payload (127.0.0.1, SLEEP, command injection)."
            if safe_mode
            else " full payloads (включая SSRF metadata)."
        )
        budget_s = int(
            scan.config.get("fuzz_max_seconds") or app_settings().fuzz_phase_max_seconds
        )
        await self._activity(
            scan,
            "phase",
            f"Fuzz — {total} endpoint(s), угрозы: {', '.join(threat_list) or 'all'}, budget {budget_s}s",
            activity_detail(
                module="fuzz",
                step="Injection fuzzing",
                verdict="info",
                reasoning=(
                    "Для каждого параметра перебираются выбранные типы угроз (xss, sqli, ssrf, …)."
                    + safe_note
                    + f" Лимит payload/param: {max_payloads or app_settings().max_fuzz_payloads_per_param}."
                ),
                result={
                    "kind": "fuzz",
                    "endpoints_planned": total,
                    "threat_types": threat_list,
                    "safe_mode": safe_mode,
                    "budget_seconds": budget_s,
                    "max_payloads_per_param": max_payloads
                    or app_settings().max_fuzz_payloads_per_param,
                },
                result_role="progress",
            ),
            extra={"phase": "fuzz"},
        )

        confirmed_only = self._confirmed_only(scan)
        verify = bool(scan.config.get("fuzz_verify", True))
        anomalies_found = 0
        fuzz_by_category: dict[str, int] = {}

        async with self._http_client(scope, rate_limiter) as http:
            await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
            fuzzer = FuzzEngine(
                http,
                safe_mode=safe_mode,
                stop_check=self._should_stop,
                verify=verify,
                confirmed_only=confirmed_only,
                max_payloads=max_payloads,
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
                    if self._skip_fuzz_report(fr):
                        continue
                    anomalies_found += 1
                    fuzz_by_category[fr.payload_type] = (
                        fuzz_by_category.get(fr.payload_type, 0) + 1
                    )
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

        await self._emit_module_complete(
            scan,
            module="fuzz",
            message=f"Fuzz завершён — {total} endpoint(s), {anomalies_found} аномалий",
            reasoning="DAST injection по параметрам с выбранными типами угроз.",
            result=fuzz_result(
                endpoints_tested=total,
                anomalies_found=anomalies_found,
                threat_types=threat_list,
                safe_mode=safe_mode,
                by_category=fuzz_by_category,
            ),
            verdict="vulnerable" if anomalies_found else "secure",
            phase="fuzz",
        )
        await self._update_phase(scan, "fuzz", fuzz_end)

    async def _phase_browser(
        self, scan: Scan, scope: ScopeEnforcer, target: Target, rate_limiter: RateLimiter
    ) -> None:
        await self._update_phase(scan, "browser", 90.0)
        await self._activity(
            scan,
            "phase",
            "Browser DAST started",
            activity_detail(
                module="browser",
                step="Playwright",
                verdict="info",
                reasoning="DOM XSS и клиентская логика; то, что не видно в plain HTTP fuzz.",
                command=f"Playwright → {target.base_url}",
                url=target.base_url,
            ),
            extra={"phase": "browser"},
        )
        browser_err: str | None = None
        pages_captured = 0
        screenshots_n = 0
        dom_count = 0

        try:
            from urllib.parse import urlparse as _urlparse

            # Reuse authenticated HTTP session cookies so DOM XSS hits behind login (DVWA).
            host = _urlparse(target.base_url).hostname or "localhost"
            pw_cookies: list[dict] = []
            async with self._http_client(scope, rate_limiter) as http:
                await apply_auth(http, auth_config_from_scan(scan.config), target.base_url)
                if http._client:
                    seen_ck: set[str] = set()
                    for c in http._client.cookies.jar:
                        domain = (c.domain or host).lstrip(".")
                        if domain.endswith(".local") or domain in ("", "local"):
                            domain = host
                        key = f"{c.name}|{domain}|{c.path or '/'}"
                        if key in seen_ck or c.name in {x["name"] for x in pw_cookies}:
                            # Prefer last value per cookie name for Playwright.
                            pw_cookies = [x for x in pw_cookies if x["name"] != c.name]
                        seen_ck.add(key)
                        pw_cookies.append(
                            {
                                "name": c.name,
                                "value": c.value,
                                "domain": domain,
                                "path": c.path or "/",
                            }
                        )

            engine = PlaywrightEngine(scope, self.scan_id, cookies=pw_cookies)
            browser_results = await engine.interact(target.base_url, max_pages=5)
            pages_captured = len(browser_results)
            # DeepScan-lite: XHR/fetch + client routes → seed endpoints
            spa_map = await engine.deep_scan_spa(target.base_url, max_pages=8)
            har_file = engine.har_dir / "session.har"
            cfg = dict(scan.config or {})
            if har_file.is_file():
                cfg["har_path"] = str(har_file)
            cfg["spa_surface"] = {
                "summary_ru": spa_map.summary_ru,
                "pages_visited": spa_map.pages_visited[:25],
                "xhr_count": len(spa_map.xhr_endpoints),
                "api_like": spa_map.api_like[:25],
                "client_routes": spa_map.client_routes[:40],
                "xhr_sample": spa_map.xhr_endpoints[:20],
            }
            scan.config = cfg
            for xe in spa_map.xhr_endpoints[:40]:
                self.db.add(
                    Endpoint(
                        scan_id=self.scan_id,
                        url=xe.get("url") or target.base_url,
                        method=xe.get("method") or "GET",
                        parameters={},
                        forms=[],
                        discovered_via="spa_xhr",
                        tags=["spa", "xhr", xe.get("resource_type") or "fetch"],
                    )
                )
            for route in spa_map.client_routes[:25]:
                from urllib.parse import urljoin

                if route.startswith("http"):
                    ru = route
                elif route.startswith("#"):
                    ru = target.base_url.split("#")[0] + route
                elif route.startswith("/"):
                    ru = urljoin(target.base_url, route)
                else:
                    continue
                self.db.add(
                    Endpoint(
                        scan_id=self.scan_id,
                        url=ru,
                        method="GET",
                        parameters={},
                        forms=[],
                        discovered_via="spa_route",
                        tags=["spa", "client_route"],
                    )
                )
            await self.db.commit()
            if spa_map.summary_ru:
                await self._event(
                    scan,
                    "browser",
                    spa_map.summary_ru,
                    detail={"spa_surface": cfg.get("spa_surface"), "phase": "browser"},
                )
            extra_urls = [br.url for br in browser_results if br.url][:8]
            extra_urls.extend(spa_map.pages_visited[:8])
            # Always include crawl seeds (DVWA xss_d etc.) — otherwise DOM XSS FN when
            # interact()/endpoint sample never hits the sink page.
            for seed in list((scan.config or {}).get("crawl_seed_urls") or [])[:20]:
                if isinstance(seed, str) and seed and seed not in extra_urls:
                    extra_urls.append(seed)
            endpoints = await self._load_endpoints()
            # Prefer DOM/XSS-looking paths before generic endpoints.
            ranked: list[str] = []
            for ep in endpoints:
                u = getattr(ep, "url", "") or ""
                if not u:
                    continue
                low = u.lower()
                if any(x in low for x in ("xss_d", "xss_r", "xss_s", "dom", "default=")):
                    ranked.insert(0, u)
                else:
                    ranked.append(u)
            for u in ranked[:25]:
                if u not in extra_urls:
                    extra_urls.append(u)
            await self._event(
                scan,
                "browser",
                f"DOM XSS probes: {len(extra_urls[:35])} URLs (seeds+endpoints)",
                detail={
                    "phase": "browser",
                    "dom_probe_urls": extra_urls[:12],
                    "cookie_names": [c.get("name") for c in pw_cookies[:12]],
                },
            )
            dom_findings = await engine.scan_dom_xss(target.base_url, extra_urls=extra_urls[:35])
            dom_count = len(dom_findings)
            for br in browser_results:
                if br.screenshot_path:
                    screenshots_n += 1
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
            browser_err = str(e)
            logger.warning("browser_phase_failed", error=browser_err)

        await self._emit_module_complete(
            scan,
            module="browser",
            message="Browser DAST завершён"
            if not browser_err
            else "Browser DAST завершён с ошибкой",
            reasoning="Playwright: обход страниц, SPA XHR map и поиск DOM XSS.",
            result=browser_result(
                pages_captured=pages_captured,
                dom_findings_count=dom_count,
                screenshots=screenshots_n,
                error=browser_err,
            ),
            verdict="vulnerable" if dom_count else ("inconclusive" if browser_err else "secure"),
            phase="browser",
        )
        await self._update_phase(scan, "browser", 95.0)

    async def _merge_finding_url(self, fp: str, evidence: dict) -> None:
        """Append URL to an existing collapsed finding instead of creating a duplicate."""
        fid = self._finding_by_fp.get(fp)
        if not fid:
            return
        result = await self.db.execute(select(Finding).where(Finding.id == fid))
        finding = result.scalar_one_or_none()
        if not finding:
            return
        ev = dict(finding.evidence or {})
        urls = list(ev.get("urls") or [])
        new_url = str(evidence.get("url") or evidence.get("request_url") or "")
        if new_url and new_url not in urls:
            urls.append(new_url)
            ev["urls"] = urls[:40]
            ev["url_count"] = len(urls)
            if not ev.get("url"):
                ev["url"] = new_url
            finding.evidence = ev
            await self.db.flush()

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
        evidence = attach_guidance_to_evidence(category, evidence, title=title)
        appendix = human_description_appendix(category, title)
        if appendix and appendix not in (description or ""):
            description = (description or "") + appendix
        # Seed urls list for collapse merges
        url0 = str(evidence.get("url") or evidence.get("request_url") or "")
        if url0:
            evidence.setdefault("urls", [url0] if url0 not in (evidence.get("urls") or []) else evidence.get("urls"))
        fp = finding_fingerprint(category=category, title=title, evidence=evidence)
        if fp in self._finding_keys:
            await self._merge_finding_url(fp, evidence)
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
        self._finding_by_fp[fp] = finding.id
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
                    finding_id=finding.id,
                    category=category,
                    evidence=evidence,
                )
        return finding

    async def _save_transactions(
        self, http: ScopedHttpClient, *, commit: bool = True
    ) -> None:
        # Each phase creates a new client, so a global index would skip the
        # first requests of later phases. Clearing the client's buffer keeps
        # repeated flushes correct for both one client and many phases.
        new_txs = list(http.transactions)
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
        http.transactions.clear()
        if commit:
            await self.db.commit()
            await self._notify_progress()

    async def _attach_coverage(self, scan: Scan) -> dict:
        """Compute coverage score + surface map, persist under scan.config."""
        from app.knowledge.coverage_map import build_coverage_map
        from app.knowledge.coverage_score import build_coverage_report

        result = await self.db.execute(select(Finding).where(Finding.scan_id == self.scan_id))
        findings = list(result.scalars().all())
        hints = [
            {
                "evidence": f.evidence or {},
                "category": f.category,
                "title": f.title,
                "url": getattr(f, "url", None),
            }
            for f in findings
        ]
        coverage = build_coverage_report(
            scan.config or {}, phases=scan.phases or {}, findings_hint=hints
        )
        try:
            endpoints = await self._load_endpoints()
        except Exception:
            endpoints = []
        cov_map = build_coverage_map(
            endpoints=endpoints, config=scan.config or {}, findings=hints
        )
        cfg = dict(scan.config or {})
        cfg["coverage"] = coverage
        cfg["coverage_map"] = cov_map
        scan.config = cfg
        await self.db.commit()
        return coverage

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

    async def _maybe_record_smb_monitor(self, scan: Scan) -> None:
        mid = (scan.config or {}).get("smb_monitor_id")
        if not mid:
            return
        try:
            from app.knowledge.smb_health import build_smb_health
            from app.scans.smb_monitor import record_monitor_health

            result = await self.db.execute(select(Finding).where(Finding.scan_id == self.scan_id))
            rows = list(result.scalars().all())
            findings = [
                {
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                    "evidence": f.evidence or {},
                    "confirmed": bool((f.evidence or {}).get("confirmed")),
                    "false_positive": bool(getattr(f, "false_positive", False)),
                    "triage_status": getattr(f, "triage_status", None) or "open",
                    "reproduction_steps": f.reproduction_steps or [],
                    "url": getattr(f, "url", None),
                }
                for f in rows
            ]
            health = build_smb_health(
                findings,
                config=scan.config or {},
                phases=scan.phases or {},
                confirmed_only_report=True,
            )
            await record_monitor_health(mid, health=health, scan_id=self.scan_id)
        except Exception as exc:
            logger.warning("smb_monitor_health_record_failed", error=str(exc))

    async def _finalize(self, scan: Scan, status: ScanStatus) -> None:
        scan.status = status
        scan.completed_at = datetime.now(timezone.utc)
        if status in (ScanStatus.COMPLETED, ScanStatus.STOPPED):
            scan.progress_percent = 100.0
            phases = dict(scan.phases or {})
            for name, data in phases.items():
                phases[name] = {**data, "status": "completed", "percent": 100.0}
            scan.phases = phases
            if not (scan.config or {}).get("coverage"):
                try:
                    await self._attach_coverage(scan)
                except Exception:
                    pass
        await self.db.commit()
        await self._notify_progress()

        # Generate report on complete OR emergency stop (partial findings still useful)
        if status in (ScanStatus.COMPLETED, ScanStatus.STOPPED) and scan.config.get(
            "generate_pdf_on_complete", True
        ):
            try:
                from app.reports.generator import ReportGenerator

                await ReportGenerator(self.db).generate(self.scan_id, "pdf")
                await self._event(
                    scan,
                    "report",
                    "PDF report generated"
                    + (" (partial — scan stopped)" if status == ScanStatus.STOPPED else ""),
                    detail={"format": "pdf", "partial": status == ScanStatus.STOPPED},
                )
            except Exception as e:
                logger.warning("pdf_auto_generate_failed", error=str(e))
