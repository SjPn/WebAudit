"""SAST-lite crypto / password-hash smells on *reachable* artifacts.

Not a substitute for full SAST on a private repo — but strengthens WEBAUDIT when
JS, source maps, .env, backups, or config files are exposed to the scanner.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

# (id, severity, title, regex, hint)
CRYPTO_SMELLS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "md5_password",
        "high",
        "MD5 used with password-like input",
        re.compile(
            r"(?is)(?:md5\s*\(\s*(?:\$)?(?:password|passwd|pwd|pass)\b|"
            r"hash\s*\(\s*['\"]md5['\"]\s*,\s*(?:\$)?(?:password|passwd)|"
            r"hashlib\.md5\s*\(\s*(?:password|passwd|pwd)|"
            r"MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"'])"
        ),
        "MD5 is not suitable for password storage — use Argon2id/bcrypt/scrypt.",
    ),
    (
        "sha1_password",
        "high",
        "SHA1 used with password-like input",
        re.compile(
            r"(?is)(?:sha1\s*\(\s*(?:\$)?(?:password|passwd|pwd)\b|"
            r"hash\s*\(\s*['\"]sha1['\"]\s*,\s*(?:\$)?(?:password|passwd)|"
            r"hashlib\.sha1\s*\(\s*(?:password|passwd|pwd))"
        ),
        "SHA1 is too fast for passwords — use a memory-hard KDF.",
    ),
    (
        "mysql_old_password",
        "critical",
        "MySQL OLD_PASSWORD / PASSWORD() hashing smell",
        re.compile(r"(?i)\b(?:OLD_PASSWORD|PASSWORD)\s*\(\s*(?:\$)?(?:password|passwd|pwd)"),
        "Legacy MySQL password functions are broken — migrate to modern KDF.",
    ),
    (
        "unsalted_hash",
        "medium",
        "Password hash without visible salt",
        re.compile(
            r"(?is)(?:password_hash|hash_password|hashPassword)\s*[:=].{0,40}"
            r"(?:md5|sha1|sha256)\s*\([^,\)]+\)"
        ),
        "Hashing passwords without a unique salt enables rainbow-table attacks.",
    ),
    (
        "diy_xor_cipher",
        "high",
        "Homemade XOR / DIY cipher smell",
        re.compile(
            r"(?is)(?:xor\s*encrypt|encrypt\s*xor|for\s*\([^)]+\)\s*\{[^}]{0,80}"
            r"[\^=]\s*(?:key|secret|password)|custom[_\s-]?cipher|homemade[_\s-]?crypto)"
        ),
        "Roll-your-own crypto is almost always broken — use vetted libraries (AES-GCM, libsodium).",
    ),
    (
        "math_random_token",
        "medium",
        "Math.random / weak RNG for token/secret",
        re.compile(
            r"(?is)(?:Math\.random\s*\([^)]*\)[^;]{0,60}(?:token|secret|password|otp|csrf)|"
            r"(?:token|secret|csrf)\s*[:=][^;]{0,40}Math\.random)"
        ),
        "Use CSPRNG (crypto.randomBytes / secrets module) for tokens.",
    ),
    (
        "ecb_mode",
        "medium",
        "AES-ECB / insecure cipher mode hint",
        re.compile(r"(?i)(?:AES/?ECB|CipherMode\.ECB|MODE_ECB|aes-128-ecb|aes-256-ecb)"),
        "ECB mode leaks patterns — prefer GCM/CTR with authenticated encryption.",
    ),
    (
        "hardcoded_aes_key",
        "critical",
        "Hardcoded AES/crypto key in source",
        re.compile(
            r"(?is)(?:aes[_\-]?key|encryption[_\-]?key|secret[_\-]?key)\s*[:=]\s*"
            r"[\"'][A-Za-z0-9+/=_-]{16,}[\"']"
        ),
        "Keys in source leak with the repo/bundle — use a secrets manager / KMS.",
    ),
    (
        "jwt_none_in_code",
        "high",
        "JWT alg=none allowed in code",
        re.compile(
            r"(?is)(?:algorithms\s*=\s*\[[^\]]*[\"']none[\"']|verify\s*=\s*False|"
            r"options\s*=\s*\{[^}]*verify_signature\s*:\s*false)"
        ),
        "Disallow alg=none and always verify signatures.",
    ),
]

ARTIFACT_PATHS = (
    "/.env",
    "/.env.example",
    "/.env.local",
    "/config.php",
    "/wp-config.php",
    "/settings.py",
    "/config/secrets.yml",
    "/application.properties",
    "/appsettings.json",
    "/web.config",
    "/composer.json",
    "/package.json",
    "/backend/config.py",
    "/src/config.js",
    "/src/config.ts",
    "/server.js",
    "/app.py",
    "/main.py",
)


def scan_text_for_crypto_smells(
    text: str,
    *,
    source_url: str,
) -> list[ScanFinding]:
    if not text or len(text) < 20:
        return []
    # Cap scan cost on huge minified bundles
    blob = text if len(text) <= 400_000 else text[:400_000]
    findings: list[ScanFinding] = []
    for smell_id, severity, title, pattern, hint in CRYPTO_SMELLS:
        m = pattern.search(blob)
        if not m:
            continue
        snippet = m.group(0)[:160].replace("\n", " ")
        findings.append(
            ScanFinding(
                title=f"{title} @ {source_url[:90]}",
                category="crypto",
                severity=severity,
                description=hint,
                evidence={
                    "attack_type": "crypto_sast_lite",
                    "smell_id": smell_id,
                    "url": source_url,
                    "match_preview": snippet,
                    "confirmed": False,
                    "note": (
                        "SAST-lite on reachable artifact — not proof of production DB hashing "
                        "unless this file is the live auth path."
                    ),
                },
                reproduction_steps=[
                    f"Open {source_url}",
                    f"Search for pattern related to {smell_id}",
                    hint,
                ],
                confirmed=False,
            )
        )
    return findings


async def _collect_artifact_texts(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    root = base_url.rstrip("/") + "/"
    urls: list[str] = [urljoin(root, p.lstrip("/")) for p in ARTIFACT_PATHS]

    for ep in endpoints[:50]:
        u = getattr(ep, "url", "") or ""
        ul = u.lower()
        if any(
            x in ul
            for x in (
                ".js",
                ".map",
                ".env",
                "config",
                ".php",
                ".py",
                ".ts",
                ".json",
                "wp-config",
            )
        ):
            urls.append(u)

    seen: set[str] = set()
    for url in urls:
        if url in seen:
            continue
        seen.add(url)
        try:
            resp = await http.get(url)
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        text = resp.text or ""
        if len(text) < 20:
            continue
        ct = (resp.headers.get("content-type") or "").lower()
        # Skip obvious HTML login walls for binary paths
        if "text/html" in ct and not any(
            x in url.lower() for x in (".php", "config", ".env", ".py", ".js")
        ):
            continue
        out.append((url, text))

        # Source map with embedded sourcesContent
        if url.endswith(".map") or "sourcemap" in ct:
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                continue
            contents = payload.get("sourcesContent") or []
            sources = payload.get("sources") or []
            if isinstance(contents, list):
                for i, src in enumerate(contents[:40]):
                    if not src or not isinstance(src, str):
                        continue
                    name = sources[i] if i < len(sources) else f"embedded[{i}]"
                    out.append((f"{url}::{name}", src))
        if len(out) >= 80:
            break
    return out


async def check_crypto_sast_lite(
    http: ScopedHttpClient,
    base_url: str,
    endpoints: list,
    *,
    extra_texts: list[tuple[str, str]] | None = None,
) -> list[ScanFinding]:
    """Scan exposed configs/JS/source maps for weak crypto & password hashing smells."""
    findings: list[ScanFinding] = []
    texts = await _collect_artifact_texts(http, base_url, endpoints)
    if extra_texts:
        texts.extend(extra_texts)

    seen_smell_url: set[str] = set()
    for url, text in texts:
        for f in scan_text_for_crypto_smells(text, source_url=url):
            key = f"{f.evidence.get('smell_id')}|{url.split('::')[0]}"
            if key in seen_smell_url:
                continue
            seen_smell_url.add(key)
            findings.append(f)
            if len(findings) >= 25:
                return findings
    return findings


def crypto_sast_manual_note() -> dict[str, Any]:
    return {
        "id": "crypto_sast_lite",
        "title_ru": "Crypto / password SAST-lite",
        "note_ru": (
            "Сканируем JS, source maps, .env/config если они доступны сканеру. "
            "Приватный репозиторий без утечки артефактов — подключайте полный SAST в CI."
        ),
    }
