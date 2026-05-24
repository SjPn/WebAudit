"""Discover potential login names from site content (WordPress, blogs, crawled pages)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from app.logging_config import get_logger
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

logger = get_logger(__name__)

AUTHOR_PATH_RE = re.compile(r"/author/([a-zA-Z0-9._-]+)/?", re.I)
AUTHOR_QUERY_RE = re.compile(r"[?&]author=(\d+)", re.I)
DISPLAY_NAME_RE = re.compile(
    r'class=["\'][^"\']*author[^"\']*["\'][^>]*>([^<]{2,80})<',
    re.I,
)
REL_AUTHOR_RE = re.compile(r'rel=["\']author["\'][^>]*href=["\']([^"\']+)["\']', re.I)


@dataclass
class UsernameDiscovery:
    usernames: list[str] = field(default_factory=list)
    sources: dict[str, str] = field(default_factory=dict)
    findings: list[ScanFinding] = field(default_factory=list)


def username_variants_from_display(name: str, slug: str | None = None) -> list[str]:
    """Build login candidates from display name / WP slug (latin)."""
    out: list[str] = []
    seen: set[str] = set()

    def add(u: str) -> None:
        u = u.strip().lower()
        if not u or len(u) < 2 or u in seen:
            return
        if not re.match(r"^[a-z0-9._-]+$", u):
            return
        seen.add(u)
        out.append(u)

    if slug:
        add(slug)
        add(slug.replace("-", "."))
        add(slug.replace("-", "_"))

    clean = re.sub(r"[^\w\s.-]", "", name or "", flags=re.UNICODE).strip()
    if not clean:
        return out

    parts = [p for p in re.split(r"[\s._-]+", clean) if len(p) >= 2]
    if not parts:
        return out

    first, *rest = parts
    last = rest[-1] if rest else ""
    add(first)
    if last:
        add(last)
        add(f"{first}.{last}")
        add(f"{first}_{last}")
        add(f"{first}{last}")
        if len(first) >= 1 and len(last) >= 2:
            add(f"{first[0]}{last}")
            add(f"{first[0]}.{last}")
    return out


async def enumerate_usernames(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    is_wordpress: bool = False,
    max_author_ids: int = 15,
) -> UsernameDiscovery:
    result = UsernameDiscovery()
    base = base_url.rstrip("/")

    if is_wordpress or await _looks_like_wordpress(http, base):
        await _wp_rest_users(http, base, result)
        await _wp_author_id_probe(http, base, result, max_author_ids)

    _parse_crawled_authors(endpoints, base, result)
    await _fetch_author_pages(http, endpoints, base, result)

    # dedupe preserving order
    merged: list[str] = []
    seen: set[str] = set()
    for u in result.usernames:
        ul = u.lower()
        if ul in seen:
            continue
        seen.add(ul)
        merged.append(ul)
    result.usernames = merged

    if merged:
        result.findings.append(
            ScanFinding(
                title=f"Potential usernames discovered ({len(merged)})",
                category="username-enum",
                severity="info",
                description=(
                    "Login candidates collected from WordPress API, author pages, and blog markup. "
                    "These will be combined with your username wordlist during credential spray."
                ),
                evidence={
                    "attack_type": "username_enumeration",
                    "usernames": merged[:40],
                    "sources": {k: v for k, v in list(result.sources.items())[:40]},
                    "confirmed": True,
                },
                confirmed=True,
            )
        )

    logger.info("username_enum_done", count=len(merged), base_url=base_url)
    return result


async def _looks_like_wordpress(http: ScopedHttpClient, base: str) -> bool:
    for path in ("/wp-login.php", "/wp-json/", "/xmlrpc.php"):
        try:
            resp = await http.get(urljoin(base + "/", path.lstrip("/")))
            if "wordpress" in (resp.text or "").lower() or "wp-json" in (resp.text or "").lower():
                return True
        except Exception:
            continue
    return False


async def _wp_rest_users(http: ScopedHttpClient, base: str, result: UsernameDiscovery) -> None:
    url = urljoin(base + "/", "wp-json/wp/v2/users")
    try:
        resp = await http.get(url)
    except Exception:
        return
    if resp.status_code != 200:
        return
    try:
        users = json.loads(resp.text or "[]")
    except json.JSONDecodeError:
        return
    if not isinstance(users, list):
        return
    for u in users[:30]:
        if not isinstance(u, dict):
            continue
        slug = u.get("slug") or ""
        name = u.get("name") or ""
        for candidate in username_variants_from_display(name, slug):
            result.usernames.append(candidate)
            result.sources.setdefault(candidate, "wordpress_rest_api")


async def _wp_author_id_probe(
    http: ScopedHttpClient, base: str, result: UsernameDiscovery, max_ids: int
) -> None:
    for author_id in range(1, max_ids + 1):
        url = f"{base}/?author={author_id}"
        try:
            resp = await http.get(url, follow_redirects=True)
        except Exception:
            continue
        final = str(resp.url) if getattr(resp, "url", None) else url
        m = AUTHOR_PATH_RE.search(urlparse(final).path)
        if m:
            slug = m.group(1).lower()
            result.usernames.append(slug)
            result.sources.setdefault(slug, f"wp_author_id={author_id}")
            for v in username_variants_from_display(slug.replace("-", " "), slug):
                result.usernames.append(v)
                result.sources.setdefault(v, f"wp_author_id={author_id}")


BLOG_URL_HINTS = re.compile(
    r"(/blog/|/news/|/post/|/article/|/authors?/|/team/|/about)",
    re.I,
)


async def _fetch_author_pages(
    http: ScopedHttpClient,
    endpoints: list,
    base: str,
    result: UsernameDiscovery,
    max_pages: int = 12,
) -> None:
    urls: list[str] = []
    seen: set[str] = set()
    for ep in endpoints:
        url = getattr(ep, "url", "") or ""
        if not url or url in seen:
            continue
        if BLOG_URL_HINTS.search(urlparse(url).path) or AUTHOR_PATH_RE.search(url):
            seen.add(url)
            urls.append(url)
    for url in urls[:max_pages]:
        try:
            resp = await http.get(url)
        except Exception:
            continue
        if resp.status_code >= 400:
            continue
        _extract_authors_from_html(resp.text or "", base, result, source="fetched_page")


def _extract_authors_from_html(html: str, base: str, result: UsernameDiscovery, source: str) -> None:
    soup = BeautifulSoup(html, "lxml")
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if "/author/" not in href.lower():
            continue
        full = href if href.startswith("http") else urljoin(base + "/", href.lstrip("/"))
        m = AUTHOR_PATH_RE.search(urlparse(full).path)
        if not m:
            continue
        slug = m.group(1).lower()
        result.usernames.append(slug)
        result.sources.setdefault(slug, source)
        label = (a.get_text() or "").strip()
        if label:
            for v in username_variants_from_display(label, slug):
                result.usernames.append(v)
                result.sources.setdefault(v, f"{source}_display")
    for tag in soup.find_all(class_=re.compile(r"author|byline|writer", re.I)):
        text = (tag.get_text() or "").strip()
        if 2 < len(text) < 80:
            for v in username_variants_from_display(text):
                result.usernames.append(v)
                result.sources.setdefault(v, f"{source}_byline")


def _parse_crawled_authors(endpoints: list, base: str, result: UsernameDiscovery) -> None:
    for ep in endpoints:
        url = getattr(ep, "url", "") or ""
        for m in AUTHOR_PATH_RE.finditer(url):
            slug = m.group(1).lower()
            result.usernames.append(slug)
            result.sources.setdefault(slug, "crawl_url_author_path")

        html = getattr(ep, "response_body", None) or getattr(ep, "body", None)
        if html:
            _extract_authors_from_html(str(html), base, result, source="crawl_markup")
