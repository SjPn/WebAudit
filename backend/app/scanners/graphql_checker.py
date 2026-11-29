"""GraphQL introspection, batching, and depth probes."""

from urllib.parse import urlparse

from app.scanners.graphql_validate import (
    confirm_graphql_endpoint,
    is_graphql_payload,
    parse_json_response,
)
from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

INTROSPECTION = '{"query":"{ __schema { types { name } } }"}'
BATCH_QUERY = '[{"query":"{ __typename }"},{"query":"{ __typename }"}]'
DEEP_QUERY = (
    '{"query":"query Deep { a1: __typename a2: __typename a3: __typename '
    'a4: __typename a5: __typename a6: __typename a7: __typename a8: __typename }"}'
)


def urlparse_path(url: str) -> str:
    return urlparse(url).path or url


async def check_graphql(http: ScopedHttpClient, base_url: str, endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    paths = {"/graphql", "/api/graphql", "/v1/graphql", "/query"}
    for ep in endpoints:
        if "graphql" in ep.url.lower():
            paths.add(urlparse_path(ep.url))

    candidates = list(paths)[:6]
    for path in candidates:
        url = path if path.startswith("http") else f"{base_url.rstrip('/')}{path}"
        if not await confirm_graphql_endpoint(http, url):
            continue

        for label, body, content_type in (
            ("introspection", INTROSPECTION, "application/json"),
            ("batching", BATCH_QUERY, "application/json"),
            ("depth", DEEP_QUERY, "application/json"),
        ):
            try:
                resp = await http.post(
                    url,
                    content=body,
                    headers={"Content-Type": content_type},
                )
            except Exception:
                continue
            ct = (resp.headers.get("content-type", "") if hasattr(resp, "headers") else "") or ""
            payload = parse_json_response(resp.text or "", ct)

            if label == "introspection" and resp.status_code == 200:
                schema = None
                if isinstance(payload, dict):
                    data = payload.get("data") if isinstance(payload.get("data"), dict) else None
                    schema = data.get("__schema") if isinstance(data, dict) else None
                if schema is None:
                    continue
                findings.append(
                    ScanFinding(
                        title="GraphQL introspection enabled",
                        category="graphql_abuse",
                        severity="medium",
                        description="__schema introspection query succeeded.",
                        evidence={"url": url, "status": resp.status_code, "confirmed_graphql": True},
                        confirmed=True,
                    )
                )

            if label == "batching" and resp.status_code == 200:
                if not isinstance(payload, list) or not payload:
                    continue
                if not all(is_graphql_payload(item) for item in payload[:3] if item is not None):
                    continue
                findings.append(
                    ScanFinding(
                        title="GraphQL batching accepted",
                        category="graphql_abuse",
                        severity="low",
                        description="Array batch query returned JSON array.",
                        evidence={"url": url, "confirmed_graphql": True},
                        confirmed=True,
                    )
                )
    return findings
