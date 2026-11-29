"""JWT / workflow / price-tamper unit tests (no live HTTP)."""

import base64
import hashlib
import hmac
import json
import time

from app.scanners.jwt_checker import (
    WEAK_HMAC_SECRETS,
    analyze_jwt_token,
    forge_alg_none_token,
)
from app.scanners.workflow_bypass import _looks_success
from app.scanners.business_logic import JSON_PRICE_BODIES, TAMPER_PARAMS


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def test_alg_none_detection():
    tok = forge_alg_none_token({"sub": "x", "role": "admin"})
    findings = analyze_jwt_token(tok, source_url="http://t/")
    assert any(f.evidence.get("attack_type") == "jwt_alg_none" for f in findings)


def test_weak_hmac_secret_crack():
    header = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64(json.dumps({"sub": "1", "exp": int(time.time()) + 3600}).encode())
    secret = "secret"
    assert secret in WEAK_HMAC_SECRETS
    sig = hmac.new(
        secret.encode(), f"{header}.{payload}".encode(), hashlib.sha256
    ).digest()
    tok = f"{header}.{payload}.{_b64(sig)}"
    findings = analyze_jwt_token(tok)
    assert any(f.evidence.get("attack_type") == "jwt_weak_secret" for f in findings)


def test_long_ttl_and_no_exp():
    header = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    now = int(time.time())
    payload = _b64(json.dumps({"sub": "1", "iat": now, "exp": now + 86400 * 90}).encode())
    tok = f"{header}.{payload}.sig"
    findings = analyze_jwt_token(tok)
    assert any(f.evidence.get("attack_type") == "jwt_long_ttl" for f in findings)

    payload2 = _b64(json.dumps({"sub": "1"}).encode())
    tok2 = f"{header}.{payload2}.sig"
    findings2 = analyze_jwt_token(tok2)
    assert any(f.evidence.get("attack_type") == "jwt_no_exp" for f in findings2)


def test_workflow_success_hints():
    assert _looks_success(200, "Thank you for your order #12")
    assert not _looks_success(200, "Payment required to continue")
    assert not _looks_success(404, "order confirmed")


def test_tamper_params_include_price_and_admin():
    keys = {p for p, _ in TAMPER_PARAMS}
    assert "price" in keys and "role" in keys
    assert any("price" in b for b in JSON_PRICE_BODIES)
