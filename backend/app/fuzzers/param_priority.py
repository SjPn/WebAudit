"""Shared param/URL prioritization for fuzz and active injection probes."""

from __future__ import annotations

from urllib.parse import urlparse

# Input names that rarely carry injection and burn timebox budget.
SKIP_PARAM_NAMES = frozenset(
    {
        "password",
        "password_new",
        "password_conf",
        "pass",
        "passwd",
        "pwd",
        "submit",
        "login",
        "change",
        "btnsign",
        "btnclear",
        "btnSign",
        "upload",
        "uploaded",
        "max_file_size",
        "security",
        "seclev_submit",
        "user_token",
        "create_db",
        "csrf",
        "csrf_token",
        "csrftoken",
        "_csrf",
        "authenticity_token",
        "csrfmiddlewaretoken",
        "_token",
        "php_session",
        "phpsessid",
    }
)

# Prefer these for XSS/SQLi/LFI (reflected / query sinks).
HIGH_VALUE_PARAMS = frozenset(
    {
        "name",
        "q",
        "search",
        "query",
        "id",
        "page",
        "file",
        "path",
        "include",
        "doc",
        "document",
        "url",
        "redirect",
        "next",
        "return",
        "message",
        "msg",
        "txtname",
        "mtxmessage",
        "default",
        "text",
        "comment",
        "title",
        "body",
        "content",
        "input",
        "data",
        "value",
        "uid",
        "user",
        "username",  # login SQLi labs — keep for sqli, skip in xss-only if needed
        "tfuname",
        "tfupass",
        "phrase",
    }
)

# XSS noise: skip unless URL path hints at XSS labs (include/redirect/phrase kept for LFI/open-redirect).
XSS_SKIP_PARAMS = frozenset(
    {
        "token",
        "step",
        "include",
        "phrase",
        "send",
        "btn",
        "submit",
        "redirect",
        "user_token",
        "csrf",
        "csrf_token",
    }
)
XSS_KEEP_PARAMS = frozenset(
    {
        "name",
        "q",
        "search",
        "query",
        "message",
        "msg",
        "default",
        "mtxmessage",
        "mtxMessage",
        "text",
        "comment",
        "title",
        "body",
        "content",
        "input",
    }
)

_VULN_PATH_HINTS = (
    "xss",
    "sqli",
    "sql",
    "lfi",
    "fi/",
    "traversal",
    "inject",
    "search",
    "guestbook",
    "comment",
)


def should_skip_param(name: str | None) -> bool:
    if not name:
        return True
    return str(name).lower() in {s.lower() for s in SKIP_PARAM_NAMES}


def should_skip_xss_param(name: str | None, url: str = "") -> bool:
    """Skip low-value XSS params unless the URL looks like an XSS sink page."""
    if not name or should_skip_param(name):
        return True
    n = str(name).lower()
    if n in {k.lower() for k in XSS_KEEP_PARAMS}:
        return False
    url_l = (url or "").lower()
    xss_url = "xss" in url_l
    if n in {s.lower() for s in XSS_SKIP_PARAMS}:
        return not xss_url
    if n.startswith("btn") or n.endswith("_token"):
        return not xss_url
    return False


def param_fuzz_score(name: str) -> int:
    """Higher = fuzz earlier."""
    n = str(name or "").lower()
    if should_skip_param(n):
        return -100
    if n in HIGH_VALUE_PARAMS or n in {h.lower() for h in HIGH_VALUE_PARAMS}:
        return 50
    if any(h in n for h in ("name", "search", "query", "msg", "text", "file", "path")):
        return 40
    if n.endswith("_id") or n == "id":
        return 45
    return 10


def sort_param_names(names: list[str]) -> list[str]:
    kept = [n for n in names if not should_skip_param(n)]
    return sorted(kept, key=lambda n: (-param_fuzz_score(n), n.lower()))


def url_injection_score(url: str) -> int:
    """Higher = probe/fuzz earlier."""
    path = urlparse(url or "").path.lower()
    score = 0
    for hint in _VULN_PATH_HINTS:
        if hint in path:
            score += 40
    for noise in ("security.php", "setup.php", "upload", "captcha", "login.php"):
        if noise in path:
            score -= 30
    return score


def looks_like_xss_payload(payload: str) -> bool:
    p = payload or ""
    pl = p.lower()
    if "<script" in pl or "</script>" in pl:
        return True
    if "<img" in pl or "<svg" in pl or "onerror=" in pl or "onload=" in pl:
        return True
    if "javascript:" in pl:
        return True
    return "<" in p and ">" in p


def unescaped_xss_in_body(payload: str, body: str) -> bool:
    """True when an XSS-shaped payload appears without HTML entity encoding."""
    if not payload or not body:
        return False
    if payload in body:
        return True
    # Common partial reflections
    for marker in ("<script", "<img", "<svg", "onerror=", "onload="):
        if marker in payload.lower() and marker in body.lower():
            # Reject if only entity-encoded form present
            if "&lt;script" in body.lower() and "<script" not in body.lower():
                continue
            return True
    return False
