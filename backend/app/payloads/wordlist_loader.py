"""Load per-module payload and credential wordlists from ``WORDLISTS_DIR``."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from app.config import get_settings
from app.payloads.catalog import Payload, PayloadType

# One file per module — drop into data/wordlists/ (or WORDLISTS_DIR in .env)
PAYLOAD_WORDLIST_FILES: dict[PayloadType, str] = {
    PayloadType.XSS: "xss.txt",
    PayloadType.SQLI: "sqli.txt",
    PayloadType.SSTI: "ssti.txt",
    PayloadType.SSRF: "ssrf.txt",
    PayloadType.PATH_TRAVERSAL: "path_traversal.txt",
    PayloadType.LFI: "lfi.txt",
    PayloadType.OPEN_REDIRECT: "open_redirect.txt",
    PayloadType.COMMAND_INJECTION: "command_injection.txt",
    PayloadType.HEADER_INJECTION: "header_injection.txt",
    PayloadType.PROTOTYPE_POLLUTION: "prototype_pollution.txt",
    PayloadType.XXE: "xxe.txt",
    PayloadType.NOSQL_INJECTION: "nosql_injection.txt",
    PayloadType.INSECURE_DESERIALIZATION: "insecure_deserialization.txt",
    PayloadType.HTTP_SMUGGLING: "http_smuggling.txt",
}

# SQLi: core probes run first in fuzz, then full sqli.txt
SQLI_CORE_FILE = "sqli_core.txt"

# Active-phase probes (separate from fuzz file if you want)
ACTIVE_SQLI_FILE = "sqli_active.txt"
SSRF_EXTENDED_FILE = "ssrf_extended.txt"

BRUTEFORCE_USERNAMES_FILE = "bruteforce_usernames.txt"
BRUTEFORCE_PASSWORDS_FILE = "bruteforce_passwords.txt"
CREDENTIAL_USERNAMES_FILE = "user.txt"
CREDENTIAL_PASSWORDS_FILE = "passwords.txt"
CREDENTIAL_PASSWORDS_TOP_FILE = "passwords-top500.txt"
CREDENTIAL_USERNAMES_TOP_FILE = "users-top150.txt"
SENSITIVE_PATHS_FILE = "sensitive_paths.txt"
ADMIN_PATHS_FILE = "admin_paths.txt"
COMMON_DIRS_FILE = "common_dirs.txt"

# Lines starting with ! are used only when safe_mode is False
UNSAFE_LINE_PREFIX = "!"


def wordlists_root() -> Path:
    return Path(get_settings().wordlists_dir).expanduser().resolve()


def _read_wordlist_file(path: Path) -> list[tuple[str, bool]]:
    """Return (line, safe_mode_allowed) pairs. Empty if missing."""
    if not path.is_file():
        return []
    name_l = path.name.lower()
    if "breach" in name_l or "stolen" in name_l:
        raise ValueError(f"Wordlist filename not permitted: {path.name}")
    out: list[tuple[str, bool]] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(UNSAFE_LINE_PREFIX):
            out.append((line[1:].strip(), False))
        else:
            out.append((line, True))
    return out


def load_payload_lines(
    filename: str,
    *,
    safe_mode: bool = True,
    limit: int | None = None,
) -> list[str]:
    """Load raw payload strings from a named file in wordlists dir."""
    path = wordlists_root() / filename
    entries = _read_wordlist_file(path)
    lines: list[str] = []
    for value, allowed in entries:
        if safe_mode and not allowed:
            continue
        lines.append(value)
        if limit and len(lines) >= limit:
            break
    return lines


def fuzz_limit_for_type(payload_type: PayloadType) -> int:
    """Per-threat fuzz cap (default 160 for all types)."""
    settings = get_settings()
    return settings.max_fuzz_payloads_per_param


def _payload_files_for_type(payload_type: PayloadType) -> list[str]:
    if payload_type == PayloadType.SQLI:
        return [SQLI_CORE_FILE, PAYLOAD_WORDLIST_FILES[PayloadType.SQLI]]
    name = PAYLOAD_WORDLIST_FILES.get(payload_type)
    return [name] if name else []


def load_payloads_for_type(
    payload_type: PayloadType,
    *,
    safe_mode: bool = True,
    limit: int | None = None,
) -> list[Payload]:
    """Wordlist files first (sqli: core → full), then builtins."""
    from app.payloads.catalog import PayloadCatalog

    cap = limit if limit is not None else fuzz_limit_for_type(payload_type)
    builtin = PayloadCatalog._builtin_payloads(payload_type, safe_mode=safe_mode, limit=cap)
    filenames = _payload_files_for_type(payload_type)
    if not filenames:
        return builtin

    seen: set[str] = set()
    merged: list[Payload] = []
    root = wordlists_root()

    for filename in filenames:
        if not filename:
            continue
        file_entries = _read_wordlist_file(root / filename)
        for value, allowed in file_entries:
            if safe_mode and not allowed:
                continue
            if value in seen:
                continue
            seen.add(value)
            merged.append(
                Payload(
                    value=value,
                    payload_type=payload_type,
                    description=f"wordlist:{filename}",
                    safe_mode_allowed=allowed,
                )
            )
            if len(merged) >= cap:
                return merged[:cap]

    if not merged:
        return builtin

    for p in builtin:
        if p.value in seen:
            continue
        seen.add(p.value)
        merged.append(p)
        if len(merged) >= cap:
            break
    return merged[:cap]


def load_path_lines(filename: str, *, limit: int | None = None) -> list[str]:
    """Load path/word lines (secrets, dir discovery, admin probes)."""
    return load_payload_lines(filename, safe_mode=True, limit=limit)


def load_sensitive_paths(*, limit: int = 80) -> list[str]:
    lines = load_path_lines(SENSITIVE_PATHS_FILE, limit=limit)
    if lines:
        return lines
    from app.payloads.patterns import SecretPatterns

    return list(SecretPatterns.SENSITIVE_PATHS)[:limit]


def load_admin_paths(*, limit: int = 40) -> list[str]:
    lines = load_path_lines(ADMIN_PATHS_FILE, limit=limit)
    if lines:
        return lines
    from app.payloads.patterns import SecretPatterns

    return list(SecretPatterns.ADMIN_PATHS)[:limit]


def load_common_dirs(*, limit: int = 400) -> list[str]:
    lines = load_path_lines(COMMON_DIRS_FILE, limit=limit)
    if lines:
        return lines
    return [
        "admin",
        "api",
        "login",
        "dashboard",
        ".env",
        ".git",
        "wp-admin",
        "backup",
        "config",
    ]


def load_active_sqli_probes(*, safe_mode: bool = True, limit: int | None = None) -> list[tuple[str, str]]:
    """(payload, label) for active SQLi — core → active file → builtins."""
    from app.scanners.sqli_active import BUILTIN_SQLI_PROBES

    cap = limit if limit is not None else fuzz_limit_for_type(PayloadType.SQLI)
    root = wordlists_root()
    probes: list[tuple[str, str]] = []
    seen: set[str] = set()

    for filename in (SQLI_CORE_FILE, ACTIVE_SQLI_FILE):
        for value, allowed in _read_wordlist_file(root / filename):
            if safe_mode and not allowed:
                continue
            if value in seen:
                continue
            seen.add(value)
            probes.append((value, f"wordlist:{filename}"))
            if len(probes) >= cap:
                return probes

    if probes:
        return probes
    if safe_mode:
        return list(BUILTIN_SQLI_PROBES.safe)
    return list(BUILTIN_SQLI_PROBES.full)


def load_ssrf_extended_urls(*, safe_mode: bool = True, limit: int = 10) -> list[str]:
    """URLs for extended SSRF phase (metadata / internal). Skipped entirely in safe_mode."""
    if safe_mode:
        return []
    lines = load_payload_lines(SSRF_EXTENDED_FILE, safe_mode=False, limit=limit)
    if lines:
        return lines
    return [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://localtest.me/",
    ]


def resolve_bruteforce_paths(
    usernames_path: str | None = None,
    passwords_path: str | None = None,
) -> tuple[str | None, str | None]:
    """Env/config paths first, then ``wordlists_dir/bruteforce_*.txt``."""
    settings = get_settings()
    user = usernames_path or settings.credential_usernames_path
    passwd = passwords_path or settings.credential_passwords_path
    root = wordlists_root()
    if not user:
        for name in (CREDENTIAL_USERNAMES_FILE, BRUTEFORCE_USERNAMES_FILE):
            candidate = root / name
            if candidate.is_file():
                user = str(candidate)
                break
    if not passwd:
        for name in (CREDENTIAL_PASSWORDS_FILE, BRUTEFORCE_PASSWORDS_FILE):
            candidate = root / name
            if candidate.is_file():
                passwd = str(candidate)
                break
    return user, passwd


@lru_cache(maxsize=1)
def wordlist_manifest() -> dict:
    """Describe which files exist and line counts (for UI/docs)."""
    root = wordlists_root()
    manifest: dict = {
        "directory": str(root),
        "bruteforce": {
            "usernames_file": BRUTEFORCE_USERNAMES_FILE,
            "passwords_file": BRUTEFORCE_PASSWORDS_FILE,
            "usernames_path_env": "CREDENTIAL_USERNAMES_PATH",
            "passwords_path_env": "CREDENTIAL_PASSWORDS_PATH",
        },
        "payload_files": {k.value: v for k, v in PAYLOAD_WORDLIST_FILES.items()},
        "sqli_core_file": SQLI_CORE_FILE,
        "active_sqli_file": ACTIVE_SQLI_FILE,
        "ssrf_extended_file": SSRF_EXTENDED_FILE,
        "fuzz_limit_per_param": get_settings().max_fuzz_payloads_per_param,
        "unsafe_prefix": UNSAFE_LINE_PREFIX,
        "files": {},
    }
    for name in sorted(
        {
            BRUTEFORCE_USERNAMES_FILE,
            BRUTEFORCE_PASSWORDS_FILE,
            CREDENTIAL_USERNAMES_FILE,
            CREDENTIAL_PASSWORDS_FILE,
            CREDENTIAL_PASSWORDS_TOP_FILE,
            CREDENTIAL_USERNAMES_TOP_FILE,
            SQLI_CORE_FILE,
            ACTIVE_SQLI_FILE,
            SSRF_EXTENDED_FILE,
            SENSITIVE_PATHS_FILE,
            ADMIN_PATHS_FILE,
            COMMON_DIRS_FILE,
        }
        | set(PAYLOAD_WORDLIST_FILES.values())
    ):
        p = root / name
        if p.is_file():
            try:
                count = len(_read_wordlist_file(p))
            except ValueError as e:
                manifest["files"][name] = {"exists": True, "error": str(e)}
                continue
            manifest["files"][name] = {"exists": True, "lines": count, "path": str(p)}
        else:
            manifest["files"][name] = {"exists": False, "path": str(p)}
    return manifest
