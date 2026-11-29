"""Recursive web crawler with form/API/GraphQL detection."""

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse, urldefrag

from bs4 import BeautifulSoup

from app.config import get_settings
from app.logging_config import get_logger
from app.scanners.graphql_validate import GRAPHQL_PROBE_PATHS, confirm_graphql_endpoint
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)
settings = get_settings()
API_PATTERNS = re.compile(r"/api/|/v\d+/|/rest/|\.json$|/swagger|/openapi", re.I)
JS_ROUTE_PATTERNS = [
    re.compile(r'path:\s*["\']([^"\']+)["\']'),
    re.compile(r'route:\s*["\']([^"\']+)["\']'),
    re.compile(r'["\']/(api|v\d+)[^"\']*["\']'),
]
HIDDEN_PARAM_PATTERNS = re.compile(
    r'(?:name|param|field)\s*[=:]\s*["\']([a-zA-Z_][a-zA-Z0-9_]*)["\']', re.I
)


@dataclass
class DiscoveredEndpoint:
    url: str
    method: str = "GET"
    content_type: str | None = None
    parameters: dict[str, Any] = field(default_factory=dict)
    forms: list[dict[str, Any]] = field(default_factory=list)
    discovered_via: str = "crawler"
    tags: list[str] = field(default_factory=list)


@dataclass
class CrawlResult:
    endpoints: list[DiscoveredEndpoint] = field(default_factory=list)
    robots_disallow: list[str] = field(default_factory=list)
    sitemap_urls: list[str] = field(default_factory=list)


class WebCrawler:
    def __init__(
        self,
        http: ScopedHttpClient,
        base_url: str,
        max_depth: int | None = None,
        max_pages: int | None = None,
        stop_check: Any = None,
        on_progress: Callable[[int, int], Awaitable[None]] | None = None,
        extra_seeds: list[str] | None = None,
    ) -> None:
        self.http = http
        self.base_url = base_url.rstrip("/")
        self.max_depth = max_depth or settings.max_crawl_depth
        self.max_pages = max_pages or settings.max_pages_per_scan
        self.stop_check = stop_check or (lambda: False)
        self.on_progress = on_progress
        self.extra_seeds = [s for s in (extra_seeds or []) if s]
        self.visited: set[str] = set()
        self.endpoints: list[DiscoveredEndpoint] = []
        self.graphql_paths_probed: int = 0
        self.graphql_paths_confirmed: int = 0

    def _normalize(self, url: str) -> str:
        url, _ = urldefrag(url)
        parsed = urlparse(url)
        path = parsed.path or "/"
        if path != "/" and path.endswith("/"):
            path = path.rstrip("/")
        return f"{parsed.scheme}://{parsed.netloc}{path}"

    def _is_same_origin(self, url: str) -> bool:
        return urlparse(url).netloc == urlparse(self.base_url).netloc

    async def crawl(self) -> CrawlResult:
        await self._parse_robots()
        await self._parse_sitemap()
        for seed in self.extra_seeds:
            if self.stop_check():
                break
            norm = self._normalize(seed)
            if norm not in self.visited:
                await self._crawl_page(norm, depth=0)
        await self._crawl_page(self.base_url, depth=0)

        await self._probe_graphql_candidates()

        return CrawlResult(
            endpoints=self.endpoints,
            robots_disallow=getattr(self, "_robots_disallow", []),
            sitemap_urls=getattr(self, "_sitemap_urls", []),
        )

    async def _parse_robots(self) -> None:
        self._robots_disallow = []
        try:
            resp = await self.http.get(urljoin(self.base_url, "/robots.txt"))
            if resp.status_code == 200:
                for line in resp.text.splitlines():
                    if line.lower().startswith("disallow:"):
                        self._robots_disallow.append(line.split(":", 1)[1].strip())
                    elif line.lower().startswith("sitemap:"):
                        sm = line.split(":", 1)[1].strip()
                        if not hasattr(self, "_sitemap_urls"):
                            self._sitemap_urls = []
                        self._sitemap_urls.append(sm)
        except Exception as e:
            logger.warning("robots_parse_failed", error=str(e))

    async def _parse_sitemap(self) -> None:
        self._sitemap_urls = getattr(self, "_sitemap_urls", [])
        sitemap_candidates = [urljoin(self.base_url, "/sitemap.xml")] + self._sitemap_urls
        for sm_url in sitemap_candidates:
            try:
                resp = await self.http.get(sm_url)
                if resp.status_code == 200 and "<url>" in resp.text:
                    soup = BeautifulSoup(resp.text, "lxml-xml")
                    for loc in soup.find_all("loc"):
                        if loc.text:
                            await self._crawl_page(loc.text.strip(), depth=0)
            except Exception as e:
                logger.debug("sitemap_parse_failed", url=sm_url, error=str(e))

    async def _crawl_page(self, url: str, depth: int) -> None:
        if self.stop_check() or depth > self.max_depth or len(self.visited) >= self.max_pages:
            return

        from app.scanners.session_keepalive import is_logout_url

        if is_logout_url(url):
            return

        normalized = self._normalize(url)
        if normalized in self.visited:
            return
        self.visited.add(normalized)

        try:
            resp = await self.http.get(normalized)
        except Exception as e:
            logger.debug("crawl_failed", url=normalized, error=str(e))
            return

        content_type = resp.headers.get("content-type", "")
        endpoint = DiscoveredEndpoint(
            url=normalized,
            method="GET",
            content_type=content_type,
            discovered_via="crawler",
        )

        if "html" in content_type:
            soup = BeautifulSoup(resp.text, "lxml")
            endpoint.forms = self._extract_forms(soup, normalized)
            endpoint.tags.extend(self._detect_page_features(soup, normalized))

            for link in soup.find_all("a", href=True):
                href = urljoin(normalized, link["href"])
                if self._is_same_origin(href):
                    await self._crawl_page(href, depth + 1)

            for script in soup.find_all("script", src=True):
                js_url = urljoin(normalized, script["src"])
                if self._is_same_origin(js_url):
                    endpoint.tags.append("has-external-js")
                    await self._crawl_page(js_url, depth + 1)

            for form in soup.find_all("form"):
                action = form.get("action") or normalized
                form_url = urljoin(normalized, action)
                if "multipart" in str(form.get("enctype", "")).lower():
                    ep = DiscoveredEndpoint(
                        url=form_url,
                        method=form.get("method", "POST").upper(),
                        forms=[self._form_to_dict(form, normalized)],
                        discovered_via="upload-form",
                        tags=["file-upload"],
                    )
                    self.endpoints.append(ep)

        elif "javascript" in content_type:
            endpoint.tags.append("javascript")
            self._extract_js_routes(resp.text, normalized)

        if API_PATTERNS.search(normalized):
            endpoint.tags.append("api")

        self.endpoints.append(endpoint)
        if self.on_progress:
            await self.on_progress(len(self.visited), len(self.endpoints))

    async def _probe_graphql_candidates(self) -> None:
        """Probe common GraphQL paths; add endpoint only when handshake returns GraphQL JSON."""
        for path in GRAPHQL_PROBE_PATHS:
            url = urljoin(self.base_url, path)
            if url in self.visited:
                continue
            self.graphql_paths_probed += 1
            if await confirm_graphql_endpoint(self.http, url):
                self.graphql_paths_confirmed += 1
                self.endpoints.append(
                    DiscoveredEndpoint(
                        url=url,
                        method="POST",
                        content_type="application/json",
                        discovered_via="graphql-probe",
                        tags=["graphql"],
                    )
                )
                logger.debug("graphql_confirmed", url=url)

    def _extract_forms(self, soup: BeautifulSoup, page_url: str) -> list[dict[str, Any]]:
        forms = []
        for form in soup.find_all("form"):
            forms.append(self._form_to_dict(form, page_url))
        return forms

    def _form_to_dict(self, form: Any, page_url: str) -> dict[str, Any]:
        action = urljoin(page_url, form.get("action") or page_url)
        inputs = []
        for inp in form.find_all(["input", "textarea", "select"]):
            inputs.append({
                "name": inp.get("name"),
                "type": inp.get("type", "text"),
                "value": inp.get("value"),
            })
        hidden = [i for i in inputs if i.get("type") == "hidden"]
        return {
            "action": action,
            "method": form.get("method", "GET").upper(),
            "inputs": inputs,
            "hidden_params": [h["name"] for h in hidden if h.get("name")],
        }

    def _detect_page_features(self, soup: BeautifulSoup, url: str) -> list[str]:
        tags: list[str] = []
        text = soup.get_text().lower()
        if any(w in text for w in ("admin", "dashboard", "manage")):
            tags.append("admin-candidate")
        if soup.find(id=re.compile(r"root|app", re.I)):
            tags.append("spa")
        return tags

    def _extract_js_routes(self, js_content: str, source_url: str) -> None:
        for pattern in JS_ROUTE_PATTERNS:
            for match in pattern.finditer(js_content):
                route = match.group(1) if match.lastindex else match.group(0)
                if route.startswith("/"):
                    full = urljoin(self.base_url, route)
                    if full not in self.visited:
                        self.endpoints.append(
                            DiscoveredEndpoint(
                                url=full,
                                discovered_via="js-route",
                                tags=["js-discovered"],
                            )
                        )
