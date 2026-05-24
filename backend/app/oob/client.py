"""Out-of-band interaction client (Interactsh-compatible public servers)."""

from __future__ import annotations

import secrets
import time
from typing import Any

import httpx

from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

# Public Interactsh-compatible registrars (ProjectDiscovery)
DEFAULT_SERVERS = [
    "https://oast.pro",
    "https://oast.live",
    "https://oast.site",
    "https://oast.online",
    "https://oast.fun",
]


class OOBSession:
    def __init__(self, domain: str, correlation_id: str, secret_key: str, server: str) -> None:
        self.domain = domain
        self.correlation_id = correlation_id
        self.secret_key = secret_key
        self.server = server.rstrip("/")
        self.subdomain = f"{correlation_id}.{domain}"

    def url(self, label: str = "x") -> str:
        token = secrets.token_hex(4)
        return f"http://{label}-{token}.{self.subdomain}"


async def register_oob_session() -> OOBSession | None:
    settings = get_settings()
    servers = getattr(settings, "oob_servers", None) or DEFAULT_SERVERS
    async with httpx.AsyncClient(timeout=15.0) as client:
        for base in servers:
            try:
                r = await client.get(f"{base}/register")
                if r.status_code != 200:
                    continue
                data = r.json()
                domain = data.get("domain") or data.get("data", {}).get("domain")
                cid = data.get("correlation-id") or data.get("correlation_id")
                secret = data.get("secret-key") or data.get("secret_key")
                if domain and cid and secret:
                    return OOBSession(domain, cid, secret, base)
            except Exception as e:
                logger.debug("oob_register_failed", server=base, error=str(e))
    return None


async def poll_interactions(session: OOBSession, *, timeout: float = 8.0) -> list[dict[str, Any]]:
    async with httpx.AsyncClient(timeout=timeout) as client:
        try:
            r = await client.get(
                f"{session.server}/poll",
                params={"id": session.correlation_id, "secret": session.secret_key},
            )
            if r.status_code != 200:
                return []
            data = r.json()
            if isinstance(data, list):
                return data
            return data.get("data") or data.get("interactions") or []
        except Exception as e:
            logger.debug("oob_poll_failed", error=str(e))
            return []


async def wait_for_interactions(
    session: OOBSession,
    *,
    wait_seconds: float = 12.0,
    poll_interval: float = 2.0,
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + wait_seconds
    seen: set[str] = set()
    collected: list[dict] = []
    while time.monotonic() < deadline:
        for item in await poll_interactions(session):
            key = str(item.get("unique-id") or item.get("raw-request", "")[:80])
            if key not in seen:
                seen.add(key)
                collected.append(item)
        if collected:
            break
        import asyncio

        await asyncio.sleep(poll_interval)
    return collected
