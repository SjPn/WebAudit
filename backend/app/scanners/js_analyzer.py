"""JavaScript file analyzer for endpoints, tokens, and secrets."""

import re
from dataclasses import dataclass, field
import json
from urllib.parse import urljoin

from app.payloads.patterns import SecretPatterns
from app.scanners.http_client import ScopedHttpClient

ENDPOINT_PATTERNS = [
    re.compile(r'["\']((?:https?://[^"\']+|/[a-zA-Z0-9_./\-{}?&=]+))["\']'),
    re.compile(r'fetch\s*\(\s*["\']([^"\']+)["\']'),
    re.compile(r'axios\.[a-z]+\s*\(\s*["\']([^"\']+)["\']'),
    re.compile(r'\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)["\']'),
    re.compile(r'url:\s*["\']([^"\']+)["\']'),
    re.compile(r'endpoint:\s*["\']([^"\']+)["\']'),
]
SOURCEMAP_PATTERN = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
COMMENT_SECRET = re.compile(
    r"(?://|/\*).*?(?:password|secret|api[_-]?key|token|credential).*?(?:\*/|$)",
    re.I | re.M,
)
HIDDEN_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\b
        \s*[:=]\s*["']([^"']{8,})["']"""
)


@dataclass
class JSAnalysisResult:
    file_url: str
    endpoints: list[str] = field(default_factory=list)
    secrets: list[dict] = field(default_factory=list)
    source_maps: list[str] = field(default_factory=list)
    source_map_details: list[dict] = field(default_factory=list)
    sensitive_comments: list[str] = field(default_factory=list)
    hidden_secrets: list[dict] = field(default_factory=list)


class JavaScriptAnalyzer:
    def __init__(self, http: ScopedHttpClient, base_url: str) -> None:
        self.http = http
        self.base_url = base_url.rstrip("/")

    async def analyze_url(self, js_url: str) -> JSAnalysisResult:
        result = JSAnalysisResult(file_url=js_url)
        try:
            resp = await self.http.get(js_url)
            if resp.status_code != 200:
                return result
            content = resp.text
        except Exception:
            return result

        result = self._analyze_content(content, js_url)
        for map_url in result.source_maps[:3]:
            map_result = await self._fetch_source_map(map_url)
            if map_result:
                result.source_map_details.append(map_result)
        return result

    def _analyze_content(self, content: str, source_url: str) -> JSAnalysisResult:
        result = JSAnalysisResult(file_url=source_url)

        for pattern in ENDPOINT_PATTERNS:
            for match in pattern.finditer(content):
                ep = match.group(1)
                if ep.startswith("/") or ep.startswith("http"):
                    full = urljoin(self.base_url, ep) if ep.startswith("/") else ep
                    if full not in result.endpoints:
                        result.endpoints.append(full)

        result.secrets = SecretPatterns.scan_content(content)
        for match in HIDDEN_SECRET_ASSIGNMENT.finditer(content):
            value = match.group(2).strip()
            if value.lower() in {"password", "changeme", "change-me", "secret", "your-token"}:
                continue
            result.hidden_secrets.append(
                {
                    "type": f"JavaScript {match.group(1)} assignment",
                    "key": match.group(1),
                    "match": f"{match.group(1)}={value[:80]}",
                    "position": match.start(),
                }
            )

        for sm in SOURCEMAP_PATTERN.finditer(content):
            map_url = urljoin(source_url, sm.group(1))
            result.source_maps.append(map_url)

        for comment in COMMENT_SECRET.finditer(content):
            result.sensitive_comments.append(comment.group()[:200])

        return result

    async def _fetch_source_map(self, map_url: str) -> dict | None:
        try:
            resp = await self.http.get(map_url)
            if resp.status_code != 200:
                return None
            payload = json.loads(resp.text or "")
        except (Exception, json.JSONDecodeError):
            return None
        if not isinstance(payload, dict) or payload.get("version") != 3:
            return None
        sources = payload.get("sources")
        mappings = payload.get("mappings")
        if not isinstance(sources, list) or not isinstance(mappings, str):
            return None
        contents = payload.get("sourcesContent")
        embedded_texts: list[tuple[str, str]] = []
        if isinstance(contents, list):
            for i, src in enumerate(contents[:40]):
                if isinstance(src, str) and len(src) > 40:
                    name = str(sources[i]) if i < len(sources) else f"embedded[{i}]"
                    embedded_texts.append((name[:200], src))
        return {
            "url": map_url,
            "sources_count": len(sources),
            "sources": [str(s)[:200] for s in sources[:30]],
            "embedded_sources": bool(embedded_texts),
            "embedded_texts": embedded_texts,
            "content_length": len(resp.content),
        }

    async def analyze_from_html(self, html: str, page_url: str) -> list[JSAnalysisResult]:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html, "lxml")
        results: list[JSAnalysisResult] = []

        for script in soup.find_all("script", src=True):
            js_url = urljoin(page_url, script["src"])
            results.append(await self.analyze_url(js_url))

        for script in soup.find_all("script", src=False):
            if script.string:
                inline_result = self._analyze_content(script.string, page_url)
                inline_result.file_url = f"{page_url}#inline"
                results.append(inline_result)

        return results
