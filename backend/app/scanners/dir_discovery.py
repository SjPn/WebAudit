"""Directory and sensitive path discovery (gobuster-style, built-in wordlist)."""

from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urljoin

from app.scanners.activity_detail import activity_detail
from app.config import get_settings
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

OnPathProbe = Callable[[dict[str, Any]], Awaitable[None]]

settings = get_settings()


def _load_wordlist() -> list[str]:
    from app.payloads.wordlist_loader import load_common_dirs

    return load_common_dirs(limit=400)


async def discover_paths(
    http: ScopedHttpClient,
    base_url: str,
    *,
    max_paths: int = 40,
    on_probe: OnPathProbe | None = None,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    wordlist = _load_wordlist()[:max_paths]
    hits: list[dict] = []

    for word in wordlist:
        test_url = urljoin(base_url.rstrip("/") + "/", word)
        try:
            resp = await http.get(test_url)
        except Exception:
            continue
        if resp.status_code in (200, 201, 204, 301, 302, 307, 401, 403):
            body_len = len(resp.text or "")
            if resp.status_code == 404:
                continue
            if resp.status_code == 403 and body_len < 200:
                if on_probe:
                    await on_probe(
                        activity_detail(
                            module="dir_discovery",
                            step=f"Directory probe /{word}",
                            command=f"GET {test_url}",
                            http_method="GET",
                            url=test_url,
                            verdict="secure",
                            reasoning="Short 403 response — path likely blocked, not exposed.",
                            response_summary=f"HTTP 403, {body_len} bytes",
                            result={"path": word, "status": 403},
                        )
                    )
                continue
            sensitive = {".env", ".git", "backup", "config", "adminer", "phpmyadmin", "wp-config"}
            is_sensitive = any(s in word.lower() for s in sensitive)
            verdict = "vulnerable" if is_sensitive and resp.status_code == 200 else "info"
            reasoning = (
                f"Interesting path /{word} responds with HTTP {resp.status_code} ({body_len} bytes)."
                if resp.status_code in (200, 301, 302)
                else f"Path /{word} returned HTTP {resp.status_code} — may exist but access restricted."
            )
            if on_probe:
                await on_probe(
                    activity_detail(
                        module="dir_discovery",
                        step=f"Directory probe /{word}",
                        command=f"GET {test_url}",
                        http_method="GET",
                        url=test_url,
                        verdict=verdict,
                        reasoning=reasoning,
                        response_summary=f"HTTP {resp.status_code}, {body_len} bytes",
                        result={"path": word, "status": resp.status_code, "length": body_len},
                    )
                )
            hits.append(
                {
                    "path": word,
                    "url": test_url,
                    "status": resp.status_code,
                    "length": body_len,
                }
            )
            if is_sensitive and resp.status_code == 200:
                findings.append(
                    ScanFinding(
                        title=f"Sensitive path exposed: /{word}",
                        category="path-discovery",
                        severity="high",
                        description=f"GET {test_url} returned HTTP {resp.status_code}.",
                        evidence={
                            "attack_type": "directory_discovery",
                            "url": test_url,
                            "status": resp.status_code,
                            "confirmed": True,
                            "proof": f"HTTP {resp.status_code}, {body_len} bytes",
                        },
                        reproduction_steps=[f"GET {test_url}"],
                        confirmed=True,
                    )
                )

    if hits and not any(f.severity in ("high", "critical") for f in findings):
        findings.append(
            ScanFinding(
                title=f"Discovered {len(hits)} interesting paths",
                category="path-discovery",
                severity="info",
                description="Common paths returned non-404 responses (review manually).",
                evidence={"attack_type": "directory_discovery", "hits": hits[:25], "confirmed": True},
                confirmed=True,
            )
        )
    return findings
