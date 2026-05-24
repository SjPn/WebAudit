"""JWT / API token weak configuration hints."""

import base64
import json
import re

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


async def check_jwt_in_responses(http: ScopedHttpClient, base_url: str, endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    bodies: list[tuple[str, str]] = [(base_url, "")]
    try:
        r = await http.get(base_url)
        bodies[0] = (base_url, r.text or "")
    except Exception:
        pass

    for ep in endpoints[:15]:
        try:
            resp = await http.get(ep.url)
            bodies.append((ep.url, resp.text or ""))
        except Exception:
            continue

    seen: set[str] = set()
    for url, body in bodies:
        for match in JWT_RE.findall(body)[:3]:
            if match in seen:
                continue
            seen.add(match)
            parts = match.split(".")
            if len(parts) != 3:
                continue
            try:
                header = json.loads(_b64url_decode(parts[0]))
                payload = json.loads(_b64url_decode(parts[1]))
            except Exception:
                continue

            alg = str(header.get("alg", "")).lower()
            if alg == "none" or alg == "":
                findings.append(
                    ScanFinding(
                        title="JWT uses alg=none or empty algorithm",
                        category="jwt",
                        severity="critical",
                        description="Token header allows unsigned JWT acceptance.",
                        evidence={"url": url, "header": header},
                        confirmed=True,
                    )
                )
            if alg in ("hs256", "hs384", "hs512"):
                findings.append(
                    ScanFinding(
                        title="JWT uses symmetric HMAC — verify secret strength",
                        category="jwt",
                        severity="info",
                        description="HMAC JWT found; test weak secrets offline if authorized.",
                        evidence={"url": url, "alg": alg},
                    )
                )
            if payload.get("exp") and isinstance(payload["exp"], (int, float)):
                import time

                if payload["exp"] < time.time():
                    findings.append(
                        ScanFinding(
                            title="Expired JWT present in response",
                            category="jwt",
                            severity="low",
                            description="Expired token leaked in page/API response.",
                            evidence={"url": url, "exp": payload["exp"]},
                        )
                    )
    return findings


async def check_json_mass_assignment(http: ScopedHttpClient, endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for ep in endpoints:
        ct = (ep.content_type or "").lower()
        if ep.method.upper() != "POST" or "json" not in ct:
            continue
        body = {"role": "admin", "is_admin": True, "admin": True}
        try:
            resp = await http.post(ep.url, json=body)
            text = (resp.text or "").lower()
            if resp.status_code in (200, 201) and any(x in text for x in ("admin", "role", "true")):
                findings.append(
                    ScanFinding(
                        title="JSON API may accept privileged fields",
                        category="jwt",
                        severity="medium",
                        description="POST with admin-like JSON fields returned success-like response.",
                        evidence={"url": ep.url, "status": resp.status_code, "body_sent": body},
                        confirmed=False,
                    )
                )
                break
        except Exception:
            continue
    return findings
