"""Playwright browser automation for SPA testing and DOM XSS sinks."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.auth.scope import ScopeEnforcer
from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()

# Marker used in probes — also hooked via page.add_init_script
DOM_XSS_MARKER = "WEBAUDIT_DOM_XSS"

_INIT_SINK_HOOK = f"""
(() => {{
  window.__wa_dom_xss = window.__wa_dom_xss || [];
  const mark = (sink, detail) => {{
    try {{
      window.__wa_dom_xss.push({{ sink, detail: String(detail).slice(0, 200), t: Date.now() }});
    }} catch (e) {{}}
  }};
  const wrap = (obj, prop, sink) => {{
    try {{
      const desc = Object.getOwnPropertyDescriptor(obj, prop);
      if (!desc || !desc.set) return;
      const orig = desc.set;
      Object.defineProperty(obj, prop, {{
        set(v) {{
          if (typeof v === 'string' && v.includes('{DOM_XSS_MARKER}')) mark(sink, v);
          return orig.call(this, v);
        }},
        get: desc.get,
        configurable: true,
      }});
    }} catch (e) {{}}
  }};
  try {{
    const _ih = Object.getOwnPropertyDescriptor(Element.prototype, 'innerHTML');
    if (_ih && _ih.set) {{
      const orig = _ih.set;
      Object.defineProperty(Element.prototype, 'innerHTML', {{
        set(v) {{
          if (typeof v === 'string' && v.includes('{DOM_XSS_MARKER}')) mark('innerHTML', v);
          return orig.call(this, v);
        }},
        get: _ih.get,
        configurable: true,
      }});
    }}
  }} catch (e) {{}}
  try {{
    const origWrite = document.write.bind(document);
    document.write = function() {{
      const s = Array.from(arguments).join('');
      if (s.includes('{DOM_XSS_MARKER}')) mark('document.write', s);
      return origWrite.apply(document, arguments);
    }};
  }} catch (e) {{}}
  try {{
    const origEval = window.eval;
    window.eval = function(s) {{
      if (typeof s === 'string' && s.includes('{DOM_XSS_MARKER}')) mark('eval', s);
      return origEval(s);
    }};
  }} catch (e) {{}}
}})();
"""


@dataclass
class BrowserResult:
    url: str
    forms_filled: int = 0
    buttons_clicked: int = 0
    dynamic_inputs: list[dict] = field(default_factory=list)
    screenshot_path: str | None = None
    har_path: str | None = None
    cookies: list[dict] = field(default_factory=list)
    discovered_urls: list[str] = field(default_factory=list)
    xhr_urls: list[str] = field(default_factory=list)


@dataclass
class SpaSurfaceMap:
    """Browser-assisted SPA / XHR discovery (DeepScan-lite)."""

    start_url: str
    pages_visited: list[str] = field(default_factory=list)
    xhr_endpoints: list[dict] = field(default_factory=list)
    api_like: list[str] = field(default_factory=list)
    client_routes: list[str] = field(default_factory=list)
    summary_ru: str = ""


class PlaywrightEngine:
    def __init__(
        self,
        scope: ScopeEnforcer,
        scan_id: str,
        headless: bool = True,
        cookies: list[dict] | None = None,
    ) -> None:
        self.scope = scope
        self.scan_id = scan_id
        self.headless = headless
        # Optional session cookies from authenticated HTTP client (name/value/domain/path).
        self.cookies = list(cookies or [])
        self.screenshot_dir = Path(settings.screenshots_dir) / scan_id
        self.har_dir = Path(settings.har_dir) / scan_id
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        self.har_dir.mkdir(parents=True, exist_ok=True)

    async def _apply_cookies(self, context: Any, page_url: str | None = None) -> None:
        if not self.cookies:
            return
        from urllib.parse import urlparse

        host = "localhost"
        if page_url:
            host = urlparse(page_url).hostname or host
        # Playwright rejects duplicate cookie names; keep last value per name.
        by_name: dict[str, dict] = {}
        for raw in self.cookies:
            name = str(raw.get("name") or "")
            if not name:
                continue
            domain = str(raw.get("domain") or host).lstrip(".")
            # httpx sometimes yields "localhost.local" — Playwright won't send those to localhost.
            if domain.endswith(".local") or domain in ("", "local"):
                domain = host
            by_name[name] = {
                "name": name,
                "value": str(raw.get("value") or ""),
                "domain": domain,
                "path": str(raw.get("path") or "/"),
            }
        try:
            await context.add_cookies(list(by_name.values()))
        except Exception as e:
            logger.warning("browser_cookies_failed", error=str(e), n=len(by_name))

    async def interact(self, start_url: str, max_pages: int = 10) -> list[BrowserResult]:
        self.scope.enforce(start_url)
        results: list[BrowserResult] = []

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            logger.warning("playwright_not_installed")
            return results

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=self.headless)
            context = await browser.new_context(
                record_har_path=str(self.har_dir / "session.har"),
                record_har_content="embed",
            )
            await self._apply_cookies(context, page_url=start_url)
            page = await context.new_page()

            try:
                await page.goto(start_url, wait_until="networkidle", timeout=30000)
                result = await self._process_page(page, start_url)
                results.append(result)

                links = await page.eval_on_selector_all(
                    "a[href]",
                    "els => els.map(e => e.href).filter(h => h.startsWith('http'))",
                )
                visited = {start_url}
                for link in links[:max_pages]:
                    if link in visited:
                        continue
                    try:
                        self.scope.enforce(link)
                        await page.goto(link, wait_until="domcontentloaded", timeout=15000)
                        visited.add(link)
                        results.append(await self._process_page(page, link))
                    except Exception as e:
                        logger.debug("browser_nav_failed", url=link, error=str(e))
            finally:
                await context.close()
                await browser.close()

        return results

    async def _process_page(self, page: Any, url: str) -> BrowserResult:
        result = BrowserResult(url=url)

        forms = await page.query_selector_all("form")
        for form in forms:
            inputs = await form.query_selector_all("input:not([type=hidden]):not([type=submit])")
            for inp in inputs:
                input_type = await inp.get_attribute("type") or "text"
                if input_type in ("text", "search", "email", "url", ""):
                    await inp.fill("webaudit-test")
                    result.forms_filled += 1
                elif input_type == "password":
                    await inp.fill("TestPass123!")

        buttons = await page.query_selector_all(
            "button:not([type=submit]), input[type=button], [role=button]"
        )
        for btn in buttons[:5]:
            try:
                if await btn.is_visible():
                    await btn.click(timeout=2000)
                    result.buttons_clicked += 1
                    await page.wait_for_timeout(500)
            except Exception:
                pass

        dynamic = await page.eval_on_selector_all(
            "input, textarea, select",
            """els => els.map(e => ({
                name: e.name, type: e.type, id: e.id,
                visible: e.offsetParent !== null
            })).filter(e => e.visible)""",
        )
        result.dynamic_inputs = dynamic

        screenshot_path = self.screenshot_dir / f"{hash(url) % 10**8}.png"
        await page.screenshot(path=str(screenshot_path), full_page=True)
        result.screenshot_path = str(screenshot_path)

        result.har_path = str(self.har_dir / "session.har")
        result.cookies = await page.context.cookies()

        result.discovered_urls = await page.eval_on_selector_all(
            "a[href]",
            "els => els.map(e => e.href)",
        )

        return result

    async def scan_dom_xss(self, start_url: str, extra_urls: list[str] | None = None) -> list[dict]:
        """Probe hash/query/input sinks for DOM XSS via Playwright instrumentation."""
        self.scope.enforce(start_url)
        findings: list[dict] = []
        probes = [
            f"<img src=x onerror=window.__wa_hit=1 //{DOM_XSS_MARKER}>",
            f"'\"><svg/onload=window.__wa_hit=1 //{DOM_XSS_MARKER}>",
            f"javascript:/*{DOM_XSS_MARKER}*/",
        ]
        urls = [start_url] + [u for u in (extra_urls or [])[:5] if u and u != start_url]
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return findings

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=self.headless)
            context = await browser.new_context()
            await self._apply_cookies(context, page_url=start_url)
            await context.add_init_script(_INIT_SINK_HOOK)
            page = await context.new_page()

            dialog_hits: list[str] = []

            async def on_dialog(dialog: Any) -> None:
                dialog_hits.append(dialog.message)
                await dialog.dismiss()

            page.on("dialog", on_dialog)

            try:
                for base in urls:
                    try:
                        self.scope.enforce(base)
                    except Exception:
                        continue

                    # 1) URL fragment / query source probes (classic DOM XSS)
                    # Include DVWA-style `default=` and page-native query keys.
                    from urllib.parse import parse_qs, quote, urlparse

                    query_keys = ["q", "search", "name", "default", "lang", "page", "redir", "url"]
                    try:
                        existing = list(parse_qs(urlparse(base).query).keys())
                        for k in existing:
                            if k not in query_keys:
                                query_keys.insert(0, k)
                    except Exception:
                        pass
                    source_suffixes: list[tuple[str, str]] = [
                        ("hash", f"#{quote(probes[0], safe='')}"),
                    ]
                    for key in query_keys[:8]:
                        source_suffixes.append(
                            (f"query_{key}", f"?{key}={quote(probes[0], safe='')}")
                        )
                    for source_kind, suffix in source_suffixes:
                        test_url = base.split("#")[0].split("?")[0] + suffix
                        try:
                            await page.goto(test_url, wait_until="domcontentloaded", timeout=20000)
                            await page.wait_for_timeout(700)
                        except Exception:
                            continue
                        hit = await self._collect_dom_hit(page, dialog_hits)
                        # DVWA DOM XSS writes query into document without our hook always firing —
                        # also accept unescaped marker in live HTML after navigation.
                        html_now = ""
                        try:
                            html_now = await page.content()
                        except Exception:
                            pass
                        reflected = DOM_XSS_MARKER in html_now and (
                            "<img" in html_now.lower()
                            or "<svg" in html_now.lower()
                            or "onerror" in html_now.lower()
                            or "<script" in html_now.lower()
                        )
                        if hit or reflected:
                            from app.knowledge.proof_exploit import attach_proof_fields

                            poe = (
                                f"DOM marker {DOM_XSS_MARKER} via {source_kind}"
                                + (f" sink={(hit or {}).get('sink')}" if hit else " html_reflection")
                            )
                            df = attach_proof_fields(
                                {
                                    "title": f"DOM XSS via {source_kind}",
                                    "description": (
                                        f"Browser sink fired for marker {DOM_XSS_MARKER} "
                                        f"from URL {source_kind}. Proof: {poe}"
                                    ),
                                    "severity": "high",
                                    "confirmed": True,
                                    "url": test_url,
                                    "source": source_kind,
                                    "sink": (hit or {}).get("sink", "html_reflection"),
                                    "payload": probes[0],
                                    "attack_type": "dom_xss",
                                    "reproduction_steps": [
                                        f"Open {test_url} in a browser",
                                        "Observe sink / script execution",
                                    ],
                                },
                                proof_of_exploit=poe,
                            )
                            findings.append(df)
                            dialog_hits.clear()
                            break

                    if findings and findings[-1].get("url", "").startswith(base.split("?")[0]):
                        # already found on this base
                        pass

                    # 2) Visible input reflection into live DOM
                    try:
                        await page.goto(base, wait_until="domcontentloaded", timeout=20000)
                    except Exception:
                        continue
                    for probe in probes[:2]:
                        inputs = await page.query_selector_all(
                            "input:not([type=hidden]):not([type=submit]):not([type=password]), textarea"
                        )
                        for inp in inputs[:10]:
                            try:
                                await inp.fill(probe)
                                await inp.press("Enter")
                            except Exception:
                                continue
                        await page.wait_for_timeout(400)
                        html = await page.content()
                        hit = await self._collect_dom_hit(page, dialog_hits)
                        if hit or (
                            DOM_XSS_MARKER in html
                            and ("<img" in html.lower() or "<svg" in html.lower())
                            and "onerror" in html.lower()
                        ):
                            from app.knowledge.proof_exploit import attach_proof_fields

                            poe = f"Live DOM contains {DOM_XSS_MARKER} (sink={(hit or {}).get('sink', 'dom')})"
                            findings.append(
                                attach_proof_fields(
                                    {
                                        "title": "DOM XSS — payload reached live DOM",
                                        "description": (
                                            "Browser DOM contains unescaped XSS probe / sink hook fired. "
                                            f"Proof: {poe}"
                                        ),
                                        "severity": "high",
                                        "confirmed": True,
                                        "url": base,
                                        "payload": probe,
                                        "sink": (hit or {}).get("sink", "dom_reflection"),
                                        "attack_type": "dom_xss",
                                        "reproduction_steps": [
                                            f"Open {base}",
                                            f"Fill input with: {probe}",
                                        ],
                                    },
                                    proof_of_exploit=poe,
                                )
                            )
                            break
                        dialog_hits.clear()
                    if any(f.get("url") == base for f in findings):
                        continue
            finally:
                await context.close()
                await browser.close()

        # Dedup by title+url
        seen: set[str] = set()
        unique: list[dict] = []
        for f in findings:
            key = f"{f.get('title')}|{f.get('url')}"
            if key in seen:
                continue
            seen.add(key)
            unique.append(f)
        return unique[:15]

    async def _collect_dom_hit(self, page: Any, dialog_hits: list[str]) -> dict | None:
        try:
            sinks = await page.evaluate("() => window.__wa_dom_xss || []")
        except Exception:
            sinks = []
        try:
            wa_hit = await page.evaluate("() => window.__wa_hit || false")
        except Exception:
            wa_hit = False
        if sinks:
            return {"sink": sinks[-1].get("sink", "hook"), "detail": sinks[-1]}
        if wa_hit:
            return {"sink": "script_exec"}
        if dialog_hits:
            return {"sink": "dialog", "detail": dialog_hits[-1]}
        try:
            html = await page.content()
            if DOM_XSS_MARKER in html and (
                "onerror=" in html.lower() or "onload=" in html.lower() or "<script" in html.lower()
            ):
                return {"sink": "html_reflection"}
        except Exception:
            pass
        return None

    async def deep_scan_spa(
        self,
        start_url: str,
        *,
        max_pages: int = 8,
        max_xhr: int = 80,
    ) -> SpaSurfaceMap:
        """DeepScan-lite: capture XHR/fetch + client routes via Chromium network."""
        self.scope.enforce(start_url)
        out = SpaSurfaceMap(start_url=start_url)
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            out.summary_ru = "Playwright не установлен"
            return out

        from urllib.parse import urljoin, urlparse

        xhr_seen: dict[str, dict] = {}
        pages: list[str] = []
        routes: set[str] = set()

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=self.headless)
            context = await browser.new_context()
            await self._apply_cookies(context, page_url=start_url)
            page = await context.new_page()

            def _on_request(req: Any) -> None:
                try:
                    rtype = (req.resource_type or "").lower()
                    method = (req.method or "GET").upper()
                    url = req.url or ""
                    if rtype not in ("xhr", "fetch") and "/api" not in url.lower() and ".json" not in url.lower():
                        if rtype not in ("document",):
                            # still keep fetch-like POST/PUT
                            if method not in ("POST", "PUT", "PATCH", "DELETE"):
                                return
                    if not url.startswith("http"):
                        return
                    key = f"{method} {url.split('?')[0]}"
                    if key in xhr_seen or len(xhr_seen) >= max_xhr:
                        return
                    try:
                        self.scope.enforce(url)
                    except Exception:
                        return
                    xhr_seen[key] = {
                        "url": url.split("?")[0],
                        "method": method,
                        "resource_type": rtype or "xhr",
                        "source": "browser_network",
                    }
                except Exception:
                    return

            page.on("request", _on_request)

            try:
                await page.goto(start_url, wait_until="networkidle", timeout=35000)
                pages.append(page.url)
                # Client-side router hints from history / anchors
                try:
                    hrefs = await page.eval_on_selector_all(
                        "a[href]",
                        "els => els.map(e => e.getAttribute('href')).filter(Boolean)",
                    )
                    for h in hrefs or []:
                        hs = str(h)
                        if hs.startswith("#/") or hs.startswith("/"):
                            routes.add(hs.split("?")[0][:200])
                        elif hs.startswith("http"):
                            try:
                                self.scope.enforce(hs)
                                path = urlparse(hs).path or "/"
                                if path and path != "/":
                                    routes.add(path)
                            except Exception:
                                pass
                except Exception:
                    pass

                # Click visible nav-ish links / SPA buttons
                click_sels = [
                    "a[href^='#/']",
                    "a[href^='/']",
                    "nav a[href]",
                    "[data-testid], [role=link]",
                ]
                clicked = 0
                for sel in click_sels:
                    if clicked >= max_pages:
                        break
                    try:
                        els = await page.query_selector_all(sel)
                    except Exception:
                        continue
                    for el in els[:6]:
                        if clicked >= max_pages:
                            break
                        try:
                            if not await el.is_visible():
                                continue
                            href = await el.get_attribute("href")
                            await el.click(timeout=2500)
                            await page.wait_for_timeout(600)
                            clicked += 1
                            cur = page.url
                            if cur not in pages:
                                pages.append(cur)
                            if href:
                                routes.add(str(href).split("?")[0][:200])
                        except Exception:
                            continue

                # Soft navigate discovered hash routes
                for route in list(routes)[:max_pages]:
                    if route.startswith("http"):
                        target = route
                    elif route.startswith("#"):
                        target = start_url.split("#")[0] + route
                    elif route.startswith("/"):
                        target = urljoin(start_url, route)
                    else:
                        continue
                    try:
                        self.scope.enforce(target)
                        await page.goto(target, wait_until="domcontentloaded", timeout=15000)
                        await page.wait_for_timeout(400)
                        if page.url not in pages:
                            pages.append(page.url)
                    except Exception:
                        continue
            finally:
                await context.close()
                await browser.close()

        out.pages_visited = pages[:40]
        out.xhr_endpoints = list(xhr_seen.values())[:max_xhr]
        out.api_like = sorted(
            {
                e["url"]
                for e in out.xhr_endpoints
                if "/api" in e["url"].lower()
                or e["url"].lower().endswith(".json")
                or "graphql" in e["url"].lower()
            }
        )[:40]
        out.client_routes = sorted(routes)[:60]
        out.summary_ru = (
            f"SPA DeepScan-lite: страниц {len(out.pages_visited)}, "
            f"XHR/fetch {len(out.xhr_endpoints)}, API-like {len(out.api_like)}, "
            f"client routes {len(out.client_routes)}"
        )
        return out

    async def capture_screenshot(self, url: str) -> str | None:
        self.scope.enforce(url)
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return None

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            try:
                await page.goto(url, timeout=30000)
                path = self.screenshot_dir / f"capture_{hash(url) % 10**8}.png"
                await page.screenshot(path=str(path))
                return str(path)
            finally:
                await browser.close()
