"""JWT / API token weak configuration + mass-assignment probes (authorized DAST)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")

# Short list only — authorized offline crack of captured HMAC JWT
WEAK_HMAC_SECRETS = (
    "secret",
    "password",
    "123456",
    "changeme",
    "jwt_secret",
    "your-256-bit-secret",
    "HS256",
    "key",
    "test",
    "admin",
    "webaudit",
)

PRIVILEGED_JSON_FIELDS = {
    "role": "admin",
    "is_admin": True,
    "admin": True,
    "isAdmin": True,
    "privilege": "admin",
    "permissions": ["admin", "*"],
    "user_type": "admin",
}


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _parse_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None
    return header, payload


def _hmac_sign(alg: str, signing_input: bytes, secret: str) -> str:
    digests = {
        "hs256": hashlib.sha256,
        "hs384": hashlib.sha384,
        "hs512": hashlib.sha512,
    }
    h = digests.get(alg.lower())
    if not h:
        return ""
    sig = hmac.new(secret.encode("utf-8"), signing_input, h).digest()
    return _b64url_encode(sig)


def analyze_jwt_token(token: str, *, source_url: str = "") -> list[ScanFinding]:
    """Static analysis of a JWT string (no HTTP)."""
    findings: list[ScanFinding] = []
    parsed = _parse_jwt(token)
    if not parsed:
        return findings
    header, payload = parsed
    alg = str(header.get("alg", "")).lower()
    parts = token.split(".")

    if alg in ("none", "") or alg == "null":
        findings.append(
            ScanFinding(
                title="JWT uses alg=none or empty algorithm",
                category="jwt",
                severity="critical",
                description="Token header allows unsigned JWT acceptance.",
                evidence={
                    "attack_type": "jwt_alg_none",
                    "url": source_url,
                    "header": header,
                    "confirmed": True,
                },
                confirmed=True,
            )
        )

    if alg in ("hs256", "hs384", "hs512") and len(parts) == 3:
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        for secret in WEAK_HMAC_SECRETS:
            expect = _hmac_sign(alg, signing_input, secret)
            if expect and hmac.compare_digest(expect, parts[2]):
                findings.append(
                    ScanFinding(
                        title=f"JWT HMAC cracked with weak secret «{secret}»",
                        category="jwt",
                        severity="critical",
                        description=(
                            "Captured JWT verifies with a common weak HMAC secret — "
                            "rotate secret, prefer asymmetric alg (RS256/ES256)."
                        ),
                        evidence={
                            "attack_type": "jwt_weak_secret",
                            "url": source_url,
                            "alg": alg,
                            "secret": secret,
                            "confirmed": True,
                        },
                        confirmed=True,
                        reproduction_steps=[
                            f"Verify JWT with secret={secret!r} (alg={alg})",
                        ],
                    )
                )
                break
        else:
            findings.append(
                ScanFinding(
                    title="JWT uses symmetric HMAC — verify secret strength",
                    category="jwt",
                    severity="info",
                    description="HMAC JWT found; weak-secret dictionary did not match.",
                    evidence={
                        "attack_type": "jwt_hmac_hint",
                        "url": source_url,
                        "alg": alg,
                        "confirmed": False,
                    },
                    diagnostic=True,
                )
            )

    now = time.time()
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None and "exp" not in payload:
        findings.append(
            ScanFinding(
                title="JWT has no exp claim (non-expiring token)",
                category="jwt",
                severity="medium",
                description="Token without expiration — stolen JWT stays valid indefinitely.",
                evidence={
                    "attack_type": "jwt_no_exp",
                    "url": source_url,
                    "payload_keys": list(payload.keys())[:20],
                    "confirmed": False,
                },
            )
        )
    elif isinstance(exp, (int, float)):
        if exp < now:
            findings.append(
                ScanFinding(
                    title="Expired JWT present in response",
                    category="jwt",
                    severity="low",
                    description="Expired token leaked in page/API response.",
                    evidence={
                        "attack_type": "jwt_expired_leak",
                        "url": source_url,
                        "exp": exp,
                    },
                )
            )
        elif isinstance(iat, (int, float)) and (exp - iat) > 86400 * 30:
            days = int((exp - iat) / 86400)
            findings.append(
                ScanFinding(
                    title=f"JWT lifetime very long (~{days} days)",
                    category="jwt",
                    severity="medium",
                    description="Long-lived JWT increases impact of token theft.",
                    evidence={
                        "attack_type": "jwt_long_ttl",
                        "url": source_url,
                        "iat": iat,
                        "exp": exp,
                        "lifetime_days": days,
                        "confirmed": False,
                    },
                )
            )
        elif exp - now > 86400 * 30:
            days = int((exp - now) / 86400)
            findings.append(
                ScanFinding(
                    title=f"JWT expires in ~{days} days (long TTL)",
                    category="jwt",
                    severity="low",
                    description="Remaining lifetime is very long — prefer short TTL + refresh.",
                    evidence={
                        "attack_type": "jwt_long_ttl",
                        "url": source_url,
                        "exp": exp,
                        "remaining_days": days,
                    },
                )
            )

    return findings


def forge_alg_none_token(payload: dict[str, Any] | None = None) -> str:
    header = {"alg": "none", "typ": "JWT"}
    body = payload or {"sub": "webaudit", "role": "admin", "iat": int(time.time())}
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(body, separators=(",", ":")).encode())
    return f"{h}.{p}."


async def check_jwt_in_responses(
    http: ScopedHttpClient, base_url: str, endpoints: list
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    bodies: list[tuple[str, str]] = []
    try:
        r = await http.get(base_url)
        bodies.append((base_url, r.text or ""))
        # Also scan Set-Cookie / Authorization-like headers lightly
        for k, v in (r.headers or {}).items():
            if "token" in k.lower() or k.lower() == "authorization" or "jwt" in k.lower():
                bodies.append((base_url, str(v)))
    except Exception:
        pass

    for ep in endpoints[:20]:
        try:
            resp = await http.get(ep.url)
            bodies.append((ep.url, resp.text or ""))
        except Exception:
            continue

    seen: set[str] = set()
    for url, body in bodies:
        for match in JWT_RE.findall(body)[:5]:
            if match in seen:
                continue
            seen.add(match)
            findings.extend(analyze_jwt_token(match, source_url=url))

    # Active: try alg=none against a few JSON/API endpoints (auth bypass probe)
    none_tok = forge_alg_none_token()
    probed = 0
    for ep in endpoints[:25]:
        if probed >= 6:
            break
        url = getattr(ep, "url", "") or ""
        if not url:
            continue
        ul = url.lower()
        if not any(x in ul for x in ("/api", "auth", "user", "me", "profile", "admin", "jwt")):
            continue
        probed += 1
        try:
            resp = await http.get(
                url,
                headers={"Authorization": f"Bearer {none_tok}"},
            )
        except Exception:
            continue
        text = (resp.text or "").lower()
        if resp.status_code in (200, 201) and any(
            m in text for m in ("admin", '"role"', "privilege", "welcome", "email")
        ) and not any(m in text for m in ("invalid token", "unauthorized", "jwt", "signature")):
            findings.append(
                ScanFinding(
                    title=f"Endpoint may accept alg=none JWT: {url[:90]}",
                    category="jwt",
                    severity="high",
                    description=(
                        "Request with unsigned alg=none Bearer token returned success-like "
                        "response with privilege markers — verify JWT library rejects alg=none."
                    ),
                    evidence={
                        "attack_type": "jwt_alg_none_accepted",
                        "url": url,
                        "status": resp.status_code,
                        "confirmed": False,
                    },
                    reproduction_steps=[
                        f"GET {url}",
                        f"Authorization: Bearer {none_tok[:40]}…",
                    ],
                    confirmed=False,
                )
            )
            break

    return findings


async def check_json_mass_assignment(
    http: ScopedHttpClient, endpoints: list
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    for ep in endpoints:
        method = (getattr(ep, "method", "POST") or "POST").upper()
        ct = (getattr(ep, "content_type", None) or "").lower()
        url = getattr(ep, "url", "") or ""
        if method not in ("POST", "PUT", "PATCH"):
            # Still try JSON APIs discovered without content_type
            if "/api" not in url.lower() and "json" not in ct:
                continue
        if method == "GET":
            continue

        body = dict(PRIVILEGED_JSON_FIELDS)
        try:
            if method in ("PUT", "PATCH"):
                resp = await http.request(method, url, json=body)
            else:
                resp = await http.post(url, json=body)
        except Exception:
            continue

        resp_ct = (resp.headers.get("content-type", "") if hasattr(resp, "headers") else "") or ""
        text = resp.text or ""
        if resp.status_code not in (200, 201):
            continue
        if "json" not in resp_ct.lower() and not text.strip().startswith("{"):
            continue
        try:
            payload = json.loads(text) if text.strip() else None
        except Exception:
            continue

        accepted = False
        if isinstance(payload, dict):
            for key in PRIVILEGED_JSON_FIELDS:
                val = payload.get(key)
                if val in (True, "admin", "Admin") or (
                    isinstance(val, list) and ("admin" in val or "*" in val)
                ):
                    accepted = True
                    break
            user = payload.get("user")
            if isinstance(user, dict) and any(
                user.get(k) in (True, "admin") for k in ("role", "is_admin", "admin", "isAdmin")
            ):
                accepted = True
        if not accepted:
            continue

        # Control: benign role should differ if mass-assignment is real
        try:
            control = await http.post(url, json={"role": "user", "is_admin": False})
            control_text = control.text or ""
            control_payload = (
                json.loads(control_text) if control_text.strip().startswith("{") else None
            )
        except Exception:
            control_payload = None

        if control_payload == payload:
            continue

        findings.append(
            ScanFinding(
                title="JSON API may accept privileged fields (mass assignment)",
                category="business-logic",
                severity="high",
                description=(
                    "POST/PUT with admin-like JSON fields echoed privilege markers — "
                    "possible mass assignment / broken AuthZ."
                ),
                evidence={
                    "attack_type": "mass_assignment_admin",
                    "url": url,
                    "status": resp.status_code,
                    "content_type": resp_ct,
                    "body_sent": body,
                    "response_preview": (text[:600] + "…") if len(text) > 600 else text,
                    "confirmed": False,
                },
                reproduction_steps=[
                    f"{method} {url}",
                    'JSON body includes "role":"admin","is_admin":true',
                ],
                confirmed=False,
            )
        )
        if len(findings) >= 5:
            break
    return findings
