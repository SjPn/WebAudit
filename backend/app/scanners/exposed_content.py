"""Build safe excerpts of exposed HTTP resources for findings UI/PDF."""

from __future__ import annotations

import json
import re
from typing import Any

DEFAULT_MAX_EXCERPT = 12_000
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*?)\s*$")
GIT_HEAD_RE = re.compile(
    r"^\s*(?:ref:\s+refs/heads/[A-Za-z0-9._/-]+|[0-9a-f]{40})\s*$", re.I
)
SECRET_KEY_HINTS = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key|database|dsn)",
    re.I,
)
SECRET_ASSIGNMENT_RE = re.compile(
    r"""(?ix)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\b
        \s*[:=]\s*["']([^"'\r\n]{8,})["']"""
)


def _looks_binary(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample[:512]:
        return True
    text_chars = sum(1 for b in sample[:512] if 32 <= b < 127 or b in (9, 10, 13))
    return text_chars < len(sample[:512]) * 0.85


def _excerpt_limit(max_chars: int | None = None) -> int:
    if max_chars is not None:
        return max_chars
    try:
        from app.config import get_settings

        return int(get_settings().finding_body_excerpt_max_chars)
    except Exception:
        return DEFAULT_MAX_EXCERPT


def build_body_excerpt(
    body: str | None,
    *,
    path: str = "",
    max_chars: int | None = None,
) -> dict[str, Any]:
    """Return excerpt fields to merge into finding evidence."""
    cap = _excerpt_limit(max_chars)
    raw = body or ""
    if not raw.strip():
        return {"content_length": 0, "excerpt": "", "truncated": False}

    sample_bytes = raw[:1024].encode("utf-8", errors="replace")
    if _looks_binary(sample_bytes):
        hex_preview = sample_bytes[:256].hex()
        return {
            "content_length": len(raw.encode("utf-8", errors="replace")),
            "excerpt": hex_preview,
            "content_encoding": "binary",
            "truncated": len(raw) > 256,
            "excerpt_note": "Бинарный файл — показаны первые байты в hex.",
        }

    truncated = len(raw) > cap
    excerpt = raw[:cap]
    if truncated:
        excerpt = excerpt.rstrip() + "\n\n… (обрезано, полный размер см. content_length)"

    line_count = excerpt.count("\n") + (1 if excerpt and not excerpt.endswith("\n") else 0)

    return {
        "content_length": len(raw),
        "excerpt": excerpt,
        "content_encoding": "text",
        "truncated": truncated,
        "line_count": line_count,
        "path": path or None,
    }


def merge_exposed_content(evidence: dict | None, body: str | None, *, path: str = "") -> dict:
    out = dict(evidence or {})
    out.update(build_body_excerpt(body, path=path or str(out.get("path") or out.get("url") or "")))
    # Keep legacy preview for older UI (first 500 chars)
    if out.get("excerpt") and not out.get("preview"):
        out["preview"] = str(out["excerpt"])[:500]
    return out


def _body_bytes(body: str | bytes | None) -> bytes:
    if isinstance(body, bytes):
        return body
    return (body or "").encode("utf-8", errors="replace")


def _is_spa_fallback(body: str, content_type: str, baseline_body: str | None) -> bool:
    if not baseline_body or "html" not in (content_type or "").lower():
        return False

    def normalize(value: str) -> str:
        value = re.sub(r"\s+", " ", value).strip().lower()
        return re.sub(r"(nonce|integrity|data-reactroot)=[\"'][^\"']+[\"']", "", value)

    return bool(body) and normalize(body) == normalize(baseline_body)


def validate_exposed_response(
    path: str,
    body: str | bytes | None,
    *,
    status: int,
    content_type: str = "",
    content_disposition: str = "",
    baseline_body: str | None = None,
) -> dict[str, Any]:
    """Fingerprint content so a 200 SPA shell is not reported as a leaked file."""
    raw = _body_bytes(body)
    text = body.decode("utf-8", errors="replace") if isinstance(body, bytes) else (body or "")
    lower_path = (path or "").lower().split("?", 1)[0]
    ct = (content_type or "").lower()
    result: dict[str, Any] = {
        "confirmed": False,
        "confirmation": "unconfirmed",
        "content_type": content_type or None,
        "content_length": len(raw),
    }

    if status != 200 or not raw:
        return result
    if _is_spa_fallback(text, content_type, baseline_body):
        result.update({"confirmation": "spa-catch-all", "spa_fallback": True})
        return result

    if lower_path.endswith((".env", ".env.local", ".env.production", ".env.backup")):
        env_lines = [m for m in (ENV_LINE_RE.match(line) for line in text.splitlines()) if m]
        secret_lines = [m for m in env_lines if SECRET_KEY_HINTS.search(m.group(1))]
        if len(env_lines) >= 2 and secret_lines:
            result.update(
                {
                    "confirmed": True,
                    "confirmation": "dotenv-key-value",
                    "env_keys": [m.group(1) for m in env_lines[:30]],
                    "secret_key_count": len(secret_lines),
                }
            )
        return result

    if "/.git/head" in lower_path:
        if GIT_HEAD_RE.match(text):
            result.update({"confirmed": True, "confirmation": "git-head"})
        return result

    if "/.git/config" in lower_path:
        if re.search(r"^\s*\[(?:core|remote\s+[^\]]+)\]", text, re.I | re.M):
            result.update({"confirmed": True, "confirmation": "git-config"})
        return result

    if lower_path.endswith(".map") and (
        "json" in ct or text.lstrip().startswith("{")
    ):
        try:
            source_map = json.loads(text)
        except json.JSONDecodeError:
            source_map = None
        if (
            isinstance(source_map, dict)
            and source_map.get("version") == 3
            and isinstance(source_map.get("sources"), list)
            and isinstance(source_map.get("mappings"), str)
        ):
            result.update({"confirmed": True, "confirmation": "source-map-json"})
        return result

    if lower_path.endswith((".json", "/api-docs", "/openapi.json")) and (
        "json" in ct or text.lstrip().startswith(("{", "["))
    ):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, dict) and (
            "openapi" in payload or "swagger" in payload or "paths" in payload
        ):
            result.update({"confirmed": True, "confirmation": "openapi-json"})
        return result

    if lower_path.endswith((".php.bak", ".php.old", ".php~", ".inc", ".config")):
        if re.search(r"<\?(?:php)?|(?:define\s*\(|db[_-]?password|connectionstring)", text, re.I):
            result.update({"confirmed": True, "confirmation": "source-or-config-text"})
        return result

    if lower_path.endswith((".npmrc", ".netrc", ".htpasswd", ".aws/credentials")):
        if re.search(r"(?:^|\n)\s*(?:_auth|token|password|aws_access_key_id|machine\s+)\s*[:=]", text, re.I):
            result.update({"confirmed": True, "confirmation": "credential-config"})
        return result

    if lower_path.endswith((".yml", ".yaml")):
        if re.search(r"(?:password|secret|token|api[_-]?key)\s*:", text, re.I):
            result.update({"confirmed": True, "confirmation": "credential-config"})
        return result

    if lower_path.endswith(".zip") and raw.startswith(b"PK"):
        result.update({"confirmed": True, "confirmation": "zip-magic"})
        return result
    if lower_path.endswith((".gz", ".tgz", ".tar.gz")) and raw.startswith(b"\x1f\x8b"):
        result.update({"confirmed": True, "confirmation": "gzip-magic"})
        return result
    if lower_path.endswith((".7z", ".7zip")) and raw.startswith(b"7z\xbc\xaf\x27\x1c"):
        result.update({"confirmed": True, "confirmation": "7z-magic"})
        return result
    if lower_path.endswith((".sql", ".dump")) and re.search(
        r"(?:create\s+table|insert\s+into|--\s*(?:mysql|postgres)|pg_dump)", text, re.I
    ):
        result.update({"confirmed": True, "confirmation": "sql-dump-signature"})
        return result
    if lower_path.endswith((".ds_store", ".dsstore")) and raw[4:8] == b"Bud1":
        result.update({"confirmed": True, "confirmation": "ds-store-magic"})
        return result

    if re.search(r"(?:^|\n)\s*index of\s+/", text, re.I) or "autoindex" in text.lower():
        result.update({"confirmed": True, "confirmation": "directory-listing"})
        return result
    if "phpinfo()" in text.lower() or (
        "php version" in text.lower() and "configuration" in text.lower()
    ):
        result.update({"confirmed": True, "confirmation": "phpinfo-output"})
        return result

    if "attachment" in (content_disposition or "").lower():
        result.update({"confirmed": True, "confirmation": "download-attachment"})
    return result


def find_credential_assignments(text: str, *, limit: int = 20) -> list[dict[str, str]]:
    """Find secret-looking assignments while returning masked values only."""
    findings: list[dict[str, str]] = []
    for match in SECRET_ASSIGNMENT_RE.finditer(text or ""):
        value = match.group(2).strip()
        if value.lower() in {"password", "changeme", "change-me", "secret", "your-token"}:
            continue
        masked = value[:2] + "…" + value[-2:] if len(value) > 6 else "••••"
        findings.append(
            {
                "key": match.group(1),
                "value_masked": masked,
                "position": str(match.start()),
            }
        )
        if len(findings) >= limit:
            break
    return findings
