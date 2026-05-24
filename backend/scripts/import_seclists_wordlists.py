#!/usr/bin/env python3
"""
Merge curated SecLists entries into WEBAUDIT data/wordlists (dedupe, keep existing first).

Usage:
  python backend/scripts/import_seclists_wordlists.py --seclists "E:/SecLists-master"
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = REPO_ROOT / "data" / "wordlists"

SKIP_SUBSTRINGS = (
    "FUZZ",
    "%s",
    "<TARGET",
    "SERVER_IP",
    "YOUR_IP",
    "OUR_IP",
    "example.com",
    "html5sec.org",
    "ha.ckers.org",
)

UNSAFE_MARKERS = (
    "sleep(",
    "SLEEP(",
    "union",
    "UNION",
    "127.0.0.1",
    "169.254",
    "metadata.",
    "file://",
    "ftp://",
    "gopher://",
    "php://",
    "expect://",
    "data://",
    "; id",
    "| id",
    "| whoami",
    "`id`",
    "$(id",
    "LOAD_FILE",
    "outfile",
    "information_schema",
    "<!ENTITY",
    "<!DOCTYPE",
    "$where",
    "O:8:",
    "__proto__",
)

# (output_filename, max_total_lines, [(relative_path, max_from_file), ...])
SECLISTS_SOURCES: dict[str, tuple[int, list[tuple[str, int]]]] = {
    "sqli.txt": (
        160,
        [
            ("Fuzzing/Databases/SQLi/quick-SQLi.txt", 80),
            ("Fuzzing/Databases/SQLi/sqli.auth.bypass.txt", 120),
            ("Fuzzing/Databases/SQLi/Generic-SQLi.txt", 80),
            ("Fuzzing/Databases/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt", 60),
            ("Fuzzing/Databases/SQLi/SQLi-Polyglots.txt", 40),
            ("Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/error_based.txt", 40),
            ("Fuzzing/Databases/SQLi/sqlmap-risk-classified/Low-Risk-Payloads/boolean_blind.txt", 30),
        ],
    ),
    "sqli_active.txt": (
        90,
        [
            ("Fuzzing/Databases/SQLi/quick-SQLi.txt", 80),
            ("Fuzzing/Databases/SQLi/sqli.auth.bypass.txt", 90),
            ("Fuzzing/Databases/SQLi/sqlmap-risk-classified/Medium-Risk-Payloads/time_blind.txt", 25),
            ("Fuzzing/Databases/SQLi/sqlmap-risk-classified/High-Risk-Payloads/error_based.txt", 25),
        ],
    ),
    "xss.txt": (
        120,
        [
            ("Fuzzing/XSS/Polyglots/XSS-Polyglots.txt", 30),
            ("Fuzzing/XSS/Polyglots/XSS-Polyglot-Ultimate-0xsobky.txt", 20),
            ("Fuzzing/XSS/human-friendly/XSS-Cheat-Sheet-PortSwigger.txt", 80),
            ("Fuzzing/XSS/human-friendly/XSS-payloadbox.txt", 50),
            ("Fuzzing/XSS/human-friendly/XSS-BruteLogic.txt", 40),
            ("Fuzzing/URI-XSS.fuzzdb.txt", 30),
        ],
    ),
    "command_injection.txt": (
        100,
        [
            ("Fuzzing/Windows-Attacks.fuzzdb.txt", 60),
            ("Fuzzing/login_bypass.txt", 40),
            ("Fuzzing/special-chars.txt", 30),
        ],
    ),
    "lfi.txt": (
        120,
        [
            ("Fuzzing/LFI/LFI-Jhaddix.txt", 120),
            ("Fuzzing/LFI/Linux/LFI-gracefulsecurity-linux.txt", 40),
            ("Fuzzing/LFI/Windows/Windows-LFI-Payloads_by-adeadfed.txt", 40),
        ],
    ),
    "path_traversal.txt": (
        80,
        [
            ("Fuzzing/LFI/LFI-Jhaddix.txt", 80),
            ("Fuzzing/LFI/LFI-linux-and-windows_by-1N3@CrowdShield.txt", 40),
        ],
    ),
    "nosql_injection.txt": (
        60,
        [
            ("Fuzzing/Databases/SQLi/NoSQL.txt", 60),
        ],
    ),
    "xxe.txt": (
        50,
        [
            ("Fuzzing/XXE-Fuzzing.txt", 50),
        ],
    ),
    "ssti.txt": (
        40,
        [
            ("Fuzzing/template-engines-expression.txt", 25),
            ("Fuzzing/template-engines-special-vars.txt", 25),
            ("Fuzzing/FormatString-Jhaddix.txt", 20),
        ],
    ),
    "open_redirect.txt": (
        40,
        [
            ("Fuzzing/HTML5sec-Injections-Jhaddix.txt", 30),
        ],
    ),
    "header_injection.txt": (
        20,
        [
            ("Fuzzing/special-chars + urlencoded.txt", 15),
        ],
    ),
    "common_dirs.txt": (
        400,
        [
            ("Discovery/Web-Content/common.txt", 500),
            ("Discovery/Web-Content/quickhits.txt", 200),
            ("Discovery/Web-Content/raft-small-directories.txt", 250),
            ("Discovery/Web-Content/burp-parameter-names.txt", 150),
            ("Discovery/Web-Content/api/api-endpoints.txt", 80),
        ],
    ),
    "sensitive_paths.txt": (
        120,
        [
            ("Discovery/Web-Content/UnixDotfiles.fuzz.txt", 80),
            ("Discovery/Web-Content/Common-DB-Backups.txt", 40),
            ("Discovery/Web-Content/versioning_metafiles.txt", 30),
            ("Discovery/Web-Content/graphql.txt", 20),
        ],
    ),
    "admin_paths.txt": (
        50,
        [
            ("Discovery/Web-Content/Logins.fuzz.txt", 50),
            ("Discovery/Web-Content/CMS/wordpress.fuzz.txt", 30),
        ],
    ),
    "user.txt": (
        500,
        [
            ("Usernames/top-usernames-shortlist.txt", 200),
            ("Usernames/cirt-default-usernames.txt", 200),
            ("Usernames/sap-default-usernames.txt", 50),
            ("Usernames/CommonAdminBase64.txt", 50),
        ],
    ),
    "passwords.txt": (
        20000,
        [
            ("Passwords/Common-Credentials/10k-most-common.txt", 10000),
            ("Passwords/Common-Credentials/500-worst-passwords.txt", 500),
            ("Passwords/Common-Credentials/2024-197_most_used_passwords.txt", 197),
            ("Passwords/Common-Credentials/2025-199_most_used_passwords.txt", 199),
            ("Passwords/Common-Credentials/probable-v2_top-1575.txt", 1575),
            ("Passwords/Default-Credentials/default-passwords.txt", 500),
            ("Passwords/Common-Credentials/darkweb2017_top-1000.txt", 1000),
        ],
    ),
}

# Curated SSRF (SecLists has no dedicated list)
SSRF_EXTRA = [
    "http://127.0.0.1/",
    "http://127.0.0.1:80/",
    "http://127.0.0.1:443/",
    "http://127.0.0.1:8080/",
    "http://127.0.0.1:8443/",
    "http://[::1]/",
    "http://localhost/",
    "http://0.0.0.0/",
    "http://169.254.169.254/",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
    "http://localtest.me/",
    "file:///etc/passwd",
    "dict://127.0.0.1:11211/",
    "gopher://127.0.0.1:6379/_INFO",
]


def _read_existing(path: Path) -> tuple[list[str], list[str]]:
    """Return (comment_header_lines, payload_lines)."""
    if not path.is_file():
        return [], []
    comments: list[str] = []
    payloads: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("#") and not payloads:
            comments.append(raw.rstrip())
            continue
        if s.startswith("!"):
            payloads.append(s[1:].strip())
        else:
            payloads.append(s)
    return comments, payloads


def _is_unsafe(line: str) -> bool:
    low = line.lower()
    return any(m.lower() in low for m in UNSAFE_MARKERS)


def _reject_line(line: str, *, kind: str) -> bool:
    if len(line) < 1 or len(line) > 1200:
        return True
    if any(x in line for x in SKIP_SUBSTRINGS):
        return True
    if kind == "xss" and len(line) > 450:
        return True
    if kind == "xss" and not any(
        x in line.lower() for x in ("<", "script", "onerror", "onload", "javascript:", "svg", "alert(")
    ):
        return True
    if kind == "sqli" and not any(
        x in line.lower()
        for x in ("'", '"', "union", " or ", " and ", "1=1", "--", "#", "sleep", "select", "order by")
    ):
        return True
    if kind == "cmd" and not any(
        x in line for x in (";", "|", "&", "%0a", "%0d", "`", "$(", "ping", "whoami", "id")
    ):
        return True
    if kind == "lfi" and not any(
        x in line.lower() for x in ("/etc/", "..", "php://", "file:", "%2e", "passwd", "win.ini")
    ):
        return True
    if kind == "path" and ".." not in line and "/etc/" not in line:
        return True
    if kind == "redirect" and not any(
        x in line.lower() for x in ("//", "http", "https", "redirect", "%2f%2f")
    ):
        return True
    if kind == "dir":
        if "/" in line and line.count("/") > 4:
            return True
        if " " in line.strip():
            return True
    if kind == "path_url" and not line.startswith("/"):
        # sensitive / admin paths
        if not line.startswith("."):
            line = "/" + line.lstrip("/")
    return False


def _normalize_dir(line: str) -> str:
    s = line.strip().strip("/")
    if not s or s.startswith("#"):
        return ""
    return s


def _normalize_path(line: str) -> str:
    s = line.strip()
    if not s:
        return ""
    if not s.startswith("/") and not s.startswith("."):
        s = "/" + s
    return s


def _read_seclists_file(path: Path, max_lines: int) -> list[str]:
    if not path.is_file():
        return []
    out: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
        if len(out) >= max_lines:
            break
    return out


def _kind_for_output(name: str) -> str:
    if name.startswith("sqli"):
        return "sqli"
    if name == "xss.txt":
        return "xss"
    if name == "command_injection.txt":
        return "cmd"
    if name == "lfi.txt":
        return "lfi"
    if name == "path_traversal.txt":
        return "path"
    if name == "open_redirect.txt":
        return "redirect"
    if name in ("common_dirs.txt",):
        return "dir"
    if name in ("sensitive_paths.txt", "admin_paths.txt"):
        return "path_url"
    return "any"


def _format_line(line: str, unsafe: bool) -> str:
    if unsafe and not line.startswith("!"):
        return "!" + line
    return line


def merge_wordlist(
    out_name: str,
    seclists_root: Path,
    max_total: int,
    sources: list[tuple[str, int]],
) -> int:
    out_path = OUT_DIR / out_name
    comments, existing = _read_existing(out_path)
    seen = set(existing)
    merged = list(existing)
    kind = _kind_for_output(out_name)

    def add_line(raw: str) -> None:
        if len(merged) >= max_total:
            return
        line = raw.strip()
        if out_name == "common_dirs.txt":
            line = _normalize_dir(line)
            if not line:
                return
        elif out_name in ("sensitive_paths.txt", "admin_paths.txt"):
            line = _normalize_path(line)
            if not line:
                return
        if _reject_line(line, kind=kind):
            return
        if line in seen:
            return
        seen.add(line)
        unsafe = _is_unsafe(line) or out_name in ("ssrf.txt", "ssrf_extended.txt", "command_injection.txt")
        merged.append(_format_line(line, unsafe))

    for rel, cap in sources:
        path = seclists_root / rel.replace("/", "\\") if "\\" in str(seclists_root) else seclists_root / rel
        path = seclists_root / rel
        for line in _read_seclists_file(path, cap):
            add_line(line)

    if out_name == "ssrf.txt":
        for line in SSRF_EXTRA:
            add_line(line)
    if out_name == "ssrf_extended.txt":
        for line in SSRF_EXTRA[6:]:
            add_line(line)

    body = "\n".join(merged) + "\n"
    out_path.write_text(body, encoding="utf-8")
    return len(merged)


def import_seclists(seclists_root: Path) -> dict[str, int]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}

    for out_name, (max_total, sources) in SECLISTS_SOURCES.items():
        counts[out_name] = merge_wordlist(out_name, seclists_root, max_total, sources)

    for extra in ("ssrf.txt", "ssrf_extended.txt"):
        if extra not in counts:
            counts[extra] = merge_wordlist(
                extra,
                seclists_root,
                30 if extra == "ssrf.txt" else 25,
                [],
            )

    return counts


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seclists", default="E:/SecLists-master")
    args = parser.parse_args()
    root = Path(args.seclists).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"SecLists not found: {root}")
    counts = import_seclists(root)
    print(f"Merged into {OUT_DIR}")
    for name, n in sorted(counts.items()):
        print(f"  {name}: {n} lines")


if __name__ == "__main__":
    main()
