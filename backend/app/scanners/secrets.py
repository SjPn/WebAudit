"""Secret and sensitive file discovery scanner."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

from app.scanners.activity_detail import activity_detail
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
                        evidence=cf,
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
            result=extra or {},
        )
        await self.on_probe(detail)

    async def _probe_path(self, url: str, path: str) -> SecretFinding | None:
        try:
            resp = await self.http.get(url)
            if resp.status_code == 200:
                severity = "critical" if ".env" in path or ".git" in path else "high"
                category = "env-exposure" if ".env" in path else "git-exposure" if ".git" in path else "backup-file"
                content_secrets = SecretPatterns.scan_content(resp.text[:10000])
                await self._emit_probe(
                    path=path,
                    url=url,
                    status=resp.status_code,
                    verdict="vulnerable",
                    reasoning=(
                        f"Path {path} returned HTTP 200 — config/backup files must not be public."
                    ),
                    extra={"content_secrets": content_secrets, "content_length": len(resp.text)},
                )
                return SecretFinding(
                    title=f"Sensitive path accessible: {path}",
                    url=url,
                    severity=severity,
                    category=category,
                    description=f"HTTP {resp.status_code} - sensitive resource may be exposed",
                    evidence={
                        "status": resp.status_code,
                        "content_length": len(resp.text),
                        "content_secrets": content_secrets,
                        "preview": resp.text[:200],
                    },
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
                if resp.status_code == 200 and any(
                    w in resp.text.lower() for w in ("login", "password", "admin", "dashboard")
                ):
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
                        evidence={"status": resp.status_code},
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
