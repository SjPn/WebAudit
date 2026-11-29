"""Shared GraphQL endpoint handshake (crawl, secrets, security checks)."""

from __future__ import annotations

import json
from typing import Any

from app.scanners.http_client import ScopedHttpClient

PING_QUERY = '{"query":"{ __typename }"}'

GRAPHQL_PROBE_PATHS = ("/graphql", "/graphiql", "/api/graphql", "/v1/graphql")


def is_graphql_payload(payload: Any) -> bool:
    if not isinstance(payload, dict):
        return False
    if "data" in payload and isinstance(payload.get("data"), (dict, type(None))):
        return True
    if "errors" in payload and isinstance(payload.get("errors"), list):
        return True
    return False


def parse_json_response(text: str, content_type: str = "") -> Any | None:
    if not (text or "").strip():
        return None
    ct = (content_type or "").lower()
    if "json" not in ct and not text.lstrip().startswith(("{", "[")):
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def response_is_graphql(resp) -> bool:
    text = resp.text or ""
    ct = (resp.headers.get("content-type", "") if hasattr(resp, "headers") else "") or ""
    payload = parse_json_response(text, ct)
    return resp.status_code in (200, 400) and is_graphql_payload(payload)


async def confirm_graphql_endpoint(http: ScopedHttpClient, url: str) -> bool:
    try:
        resp = await http.post(
            url,
            content=PING_QUERY,
            headers={"Content-Type": "application/json"},
        )
        return response_is_graphql(resp)
    except Exception:
        return False
