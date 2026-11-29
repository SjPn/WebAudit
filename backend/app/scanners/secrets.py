"""Secret and sensitive file discovery scanner."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from app.scanners.activity_detail import activity_detail
from app.scanners.exposed_content import (
    find_credential_assignments,
    merge_exposed_content,
    validate_exposed_response,
)
from app.scanners.graphql_validate import confirm_graphql_endpoint
from app.logging_config import get_logger
from app.payloads.patterns import SecretPatterns
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)

OnProbe = Callable[[dict[str, Any]], Awaitable[None]]


@dataclass
class SecretFinding:
    title: str
    url: str
    severity: str
    category: str
    description: str
    evidence: dict = field(default_factory=dict)
    confirmed: bool = True
    reproduction_steps: list[str] = field(default_factory=list)


class SecretScanner:
    def __init__(
        self,
        http: ScopedHttpClient,
        base_url: str,
        stop_check=None,
        on_probe: OnProbe | None = None,
    ) -> None:
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.stop_check = stop_check or (lambda: False)
        self.on_probe = on_probe

    async def scan(self) -> list[SecretFinding]:
        findings: list[SecretFinding] = []
        baseline_body = ""
        try:
            baseline_resp = await self.http.get(self.base_url)
            baseline_body = baseline_resp.text or ""
            credential_assignments = find_credential_assignments(baseline_body)
            for assignment in credential_assignments:
                findings.append(
                    SecretFinding(
                        title=f"Public credential-like assignment: {assignment['key']}",
                        url=self.base_url,
                        severity="high",
                        category="hardcoded-secret",
                        description=(
                            "A public HTML/JSON response contains a secret-looking assignment. "
                            "The value is masked in the finding evidence."
                        ),
                        evidence={
                            "attack_type": "public_credential_assignment",
                            "url": self.base_url,
                            **assignment,
                            "confirmed": False,
                        },
                        confirmed=False,
                        reproduction_steps=[f"GET {self.base_url}"],
                    )
                )
        except Exception:
            pass

        from app.payloads.wordlist_loader import load_admin_paths, load_sensitive_paths

        sensitive_paths = load_sensitive_paths()
        admin_paths = load_admin_paths()

        for path in sensitive_paths:
            if self.stop_check():
                break
            url = urljoin(self.base_url, path)
            finding = await self._probe_path(url, path)
            if finding:
                findings.append(finding)

        for path in admin_paths:
            if self.stop_check():
                break
            url = urljoin(self.base_url, path)
            finding = await self._probe_admin(url)
            if finding:
                findings.append(finding)

        try:
            resp = await self.http.get(self.base_url)
            content_findings = SecretPatterns.scan_content(resp.text)
            for cf in content_findings:
                findings.append(
                    SecretFinding(
                        title=f"Secret pattern detected: {cf['type']}",
                        url=self.base_url,
                        severity=cf["severity"],
                        category="hardcoded-secret",
                        description=f"Pattern '{cf['type']}' found in page content",
                        evidence={**cf, "attack_type": "content_secret", "confirmed": True},
                        confirmed=True,
                    )
                )
        except Exception as e:
            logger.debug("content_scan_failed", error=str(e))

        return findings

    async def _emit_probe(
        self,
        *,
        path: str,
        url: str,
        status: int | None,
        verdict: str,
        reasoning: str,
        extra: dict | None = None,
    ) -> None:
        if not self.on_probe:
            return
        detail = activity_detail(
            module="secrets",
            step=f"Probe sensitive path {path}",
            command=f"GET {url}",
            http_method="GET",
            url=url,
            verdict=verdict,
            reasoning=reasoning,
            request_summary=f"GET {url}",
            response_summary=f"HTTP {status}" if status is not None else "request failed",
            result={"kind": "secrets", "path": path, **(extra or {})},
            result_role="probe",
        )
        await self.on_probe(detail)

    async def _probe_path(self, url: str, path: str) -> SecretFinding | None:
        try:
            resp = await self.http.get(url)
            if resp.status_code == 200:
                p = (path or "").lower().strip()
                is_graphql = p.endswith("/graphql") or p == "/graphql" or p.endswith("/graphiql") or p == "/graphiql"

                if is_graphql:
                    if not await confirm_graphql_endpoint(self.http, url):
                        await self._emit_probe(
                            path=path,
                            url=url,
                            status=resp.status_code,
                            verdict="info",
                            reasoning=(
                                "Путь доступен (HTTP 200), но handshake не вернул GraphQL JSON "
                                "— finding не создаётся."
                            ),
                            extra={},
                        )
                        return None

                is_robots = p.endswith("/robots.txt") or p == "robots.txt" or p == "/robots.txt"
                is_benign_metadata = p.endswith(
                    ("/sitemap.xml", "/security.txt", "/.gitignore", "/package.json", "/yarn.lock", "/composer.json")
                )
                if is_benign_metadata and not is_robots:
                    await self._emit_probe(
                        path=path,
                        url=url,
                        status=resp.status_code,
                        verdict="info",
                        reasoning="Публичный metadata-файл доступен; это не считается утечкой сам по себе.",
                    )
                    return None

                confirmation = validate_exposed_response(
                    path,
                    resp.content,
                    status=resp.status_code,
                    content_type=resp.headers.get("content-type", ""),
                    content_disposition=resp.headers.get("content-disposition", ""),
                    baseline_body=baseline_body,
                )
                if not is_robots and not confirmation["confirmed"]:
                    await self._emit_probe(
                        path=path,
                        url=url,
                        status=resp.status_code,
                        verdict="info",
                        reasoning=(
                            "HTTP 200 получен, но содержимое не подтверждает утечку "
                            f"({confirmation['confirmation']}); finding не создаётся."
                        ),
                        extra={"confirmation": confirmation["confirmation"]},
                    )
                    return None
                severity = (
                    "critical"
                    if ".env" in p or ".git" in p
                    else ("high" if confirmation["confirmation"] == "source-map-json" else ("info" if is_robots else "high"))
                )
                category = (
                    "env-exposure"
                    if ".env" in p
                    else (
                        "git-exposure"
                        if ".git" in p
                        else (
                            "source-map-exposure"
                            if confirmation["confirmation"] == "source-map-json"
                            else ("robots-txt" if is_robots else "backup-file")
                        )
                    )
                )
                content_secrets = SecretPatterns.scan_content(resp.text[:10000])
                await self._emit_probe(
                    path=path,
                    url=url,
                    status=resp.status_code,
                    verdict="info" if is_robots else "vulnerable",
                    reasoning=(
                        f"robots.txt доступен (HTTP 200) — это нормально, но может раскрывать скрытые пути."
                        if is_robots
                        else f"Path {path} returned HTTP 200 — config/backup files must not be public."
                    ),
                    extra={"content_secrets": content_secrets, "content_length": len(resp.text)},
                )
                body_evidence = merge_exposed_content(
                    {
                        "attack_type": "robots_txt" if is_robots else "secrets_path",
                        "path": path,
                        "url": url,
                        "status": resp.status_code,
                        "content_secrets": content_secrets,
                        **confirmation,
                        "confirmed": True,
                    },
                    resp.text,
                    path=path,
                )
                return SecretFinding(
                    title=f"Sensitive path accessible: {path}",
                    url=url,
                    severity=severity,
                    category=category,
                    description=(
                        "robots.txt доступен (HTTP 200). Обычно это не уязвимость, но проверьте, "
                        "не перечисляет ли он чувствительные/админ пути."
                        if is_robots
                        else f"HTTP {resp.status_code} - sensitive resource may be exposed"
                    ),
                    evidence=body_evidence,
                    confirmed=True,
                    reproduction_steps=[f"GET {url}"],
                )
            await self._emit_probe(
                path=path,
                url=url,
                status=resp.status_code,
                verdict="secure",
                reasoning=f"Path {path} is not publicly readable (HTTP {resp.status_code}).",
            )
        except Exception as exc:
            await self._emit_probe(
                path=path,
                url=url,
                status=None,
                verdict="inconclusive",
                reasoning=f"Probe failed: {exc}",
            )
        return None

    async def _probe_admin(self, url: str) -> SecretFinding | None:
        try:
            resp = await self.http.get(url)
            if resp.status_code in (200, 401, 403):
                if resp.status_code == 200:
                    ct = (resp.headers.get("content-type", "") if hasattr(resp, "headers") else "") or ""
                    text = (resp.text or "")
                    low = text.lower()
                    # Reduce false positives: require HTML login form hints, not just keywords.
                    looks_like_html = "html" in ct.lower() or "<html" in low or "<form" in low
                    has_password_field = (
                        'type="password"' in low
                        or "type='password'" in low
                        or 'name="password"' in low
                        or "name='password'" in low
                    )
                    has_login_form = ("<form" in low) and ("login" in low or "sign in" in low or "auth" in low)
                    if looks_like_html and (has_password_field or has_login_form):
                        await self._emit_probe(
                            path=url,
                            url=url,
                            status=resp.status_code,
                            verdict="info",
                            reasoning="Admin/login surface reachable — note for credential testing, not always a vuln.",
                        )
                        return SecretFinding(
                            title=f"Admin panel candidate: {url}",
                            url=url,
                            severity="info",
                            category="admin-panel",
                            description="Potential administrative interface discovered",
                            evidence={
                                "attack_type": "admin_panel",
                                "path": url,
                                "status": resp.status_code,
                                "content_type": ct,
                                "confirmed": True,
                            },
                            confirmed=True,
                        )
            await self._emit_probe(
                path=url,
                url=url,
                status=resp.status_code,
                verdict="info",
                reasoning=f"Admin path returned HTTP {resp.status_code} without obvious login UI.",
            )
        except Exception:
            pass
        return None
