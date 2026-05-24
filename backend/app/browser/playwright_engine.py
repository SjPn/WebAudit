"""Playwright browser automation for SPA testing."""

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.auth.scope import ScopeEnforcer
from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()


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


class PlaywrightEngine:
    def __init__(
        self,
        scope: ScopeEnforcer,
        scan_id: str,
        headless: bool = True,
    ) -> None:
        self.scope = scope
        self.scan_id = scan_id
        self.headless = headless
        self.screenshot_dir = Path(settings.screenshots_dir) / scan_id
        self.har_dir = Path(settings.har_dir) / scan_id
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        self.har_dir.mkdir(parents=True, exist_ok=True)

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

    async def scan_dom_xss(self, start_url: str) -> list[dict]:
        """Inject XSS probes in visible inputs and detect reflection in live DOM."""
        self.scope.enforce(start_url)
        findings: list[dict] = []
        probes = [
            "<img src=x onerror=WEBAUDIT_DOM_XSS>",
            "'\"><svg/onload=WEBAUDIT_DOM_XSS>",
        ]
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            return findings

        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=self.headless)
            page = await browser.new_page()
            try:
                await page.goto(start_url, wait_until="domcontentloaded", timeout=30000)
                for probe in probes:
                    inputs = await page.query_selector_all(
                        "input:not([type=hidden]):not([type=submit]), textarea"
                    )
                    for inp in inputs[:8]:
                        try:
                            await inp.fill(probe)
                        except Exception:
                            continue
                    html = await page.content()
                    if "WEBAUDIT_DOM_XSS" in html and probe.split("WEBAUDIT")[0] in html:
                        findings.append(
                            {
                                "title": "DOM XSS — payload reflected in page",
                                "description": "Browser DOM contains unescaped XSS probe marker.",
                                "severity": "high",
                                "confirmed": True,
                                "url": start_url,
                                "payload": probe,
                                "reproduction_steps": [
                                    f"Open {start_url}",
                                    f"Fill input with: {probe}",
                                ],
                            }
                        )
                        break
            finally:
                await browser.close()
        return findings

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
