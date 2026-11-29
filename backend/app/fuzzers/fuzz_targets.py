"""Select and classify endpoints suitable for injection fuzzing."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

_STATIC_EXT = frozenset(
    {
        ".js",
        ".css",
        ".map",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".ico",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".svg",
        ".webp",
        ".mp4",
        ".mp3",
        ".pdf",
    }
)

_LOGIN_HINTS = re.compile(
    r"(login|signin|sign-in|auth|passwd|password|bank/main\.jsp|doLogin|login\.jsp)",
    re.I,
)

_DYNAMIC_HINTS = re.compile(
    r"\.(php|asp|aspx|jsp|jspx|cgi|pl|do|action|cfm|html?)(\?|$|/)",
    re.I,
)

_JS_BODY_MARKERS = ("function(", "/*!", "jquery", "webpack", "exports.", "const ", "var ")


def is_static_asset_url(url: str) -> bool:
    path = urlparse(url).path.lower()
    if any(path.endswith(ext) for ext in _STATIC_EXT):
        return True
    if "/resources/js/" in path or "/static/" in path or "/assets/" in path:
        if path.endswith(".js") or ".min." in path:
            return True
    return False


def looks_like_static_body(sample: str) -> bool:
    head = (sample or "")[:1200]
    low = head.lstrip().lower()
    if low.startswith("<!doctype") or low.startswith("<html") or "<body" in low[:500]:
        return False
    if low.strip().startswith(("{", "[")) and '"version"' in low:
        return False
    return any(m in low for m in _JS_BODY_MARKERS)


def is_reflection_noise(baseline_sample: str, payload: str, content_length_delta: int) -> bool:
    """Reflection in unchanged static asset body is not an injection signal."""
    if not payload or len(payload) < 2:
        return True
    if payload in (baseline_sample or ""):
        return True
    if content_length_delta == 0 and looks_like_static_body(baseline_sample):
        return True
    return False


def allow_synthetic_probe_params(url: str, has_forms: bool) -> bool:
    if has_forms:
        return True
    if "?" in url:
        return True
    return bool(_DYNAMIC_HINTS.search(url))


def endpoint_priority(ep: Any) -> int:
    """Higher = fuzz earlier."""
    from app.fuzzers.param_priority import url_injection_score

    url = str(getattr(ep, "url", "") or "")
    path = urlparse(url).path.lower()
    score = 0
    if is_static_asset_url(url):
        return -100
    score += url_injection_score(url)
    if _LOGIN_HINTS.search(url) or _LOGIN_HINTS.search(path):
        score += 20  # useful for auth SQLi, but below xss/sqli lab paths
    if _DYNAMIC_HINTS.search(url):
        score += 30
    params = getattr(ep, "parameters", None) or {}
    forms = getattr(ep, "forms", None) or []
    if params:
        score += 20 + min(len(params), 5)
    if forms:
        score += 15 + min(len(forms), 3)
    tags = getattr(ep, "tags", None) or []
    if any("form" in str(t).lower() for t in tags):
        score += 10
    if "?" in url:
        score += 5
    # Deprioritize config/setup pages that burn fuzz budget
    if "security.php" in path or "setup.php" in path:
        score -= 80
    return score


def select_fuzz_endpoints(endpoints: list[Any], max_count: int = 30) -> list[Any]:
    ranked = sorted(endpoints, key=endpoint_priority, reverse=True)
    selected: list[Any] = []
    for ep in ranked:
        if endpoint_priority(ep) < 0:
            continue
        selected.append(ep)
        if len(selected) >= max_count:
            break
    return selected
