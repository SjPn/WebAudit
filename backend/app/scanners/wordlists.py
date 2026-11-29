"""Load user-supplied username/password wordlists from local files."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from app.config import get_settings

settings = get_settings()


def load_lines(path: str | None) -> list[str]:
    if not path:
        return []
    p = Path(path).expanduser()
    if not p.is_file():
        return []
    # reject breach dumps by filename heuristic (same as CredentialAuditor)
    name_l = p.name.lower()
    if "breach" in name_l or "stolen" in name_l:
        raise ValueError(f"Wordlist filename not permitted: {p.name}")
    return [line.strip() for line in p.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]


@lru_cache(maxsize=4)
def load_credential_wordlists(
    usernames_path: str | None,
    passwords_path: str | None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return (tuple(load_lines(usernames_path)), tuple(load_lines(passwords_path)))


def default_credential_paths() -> tuple[str | None, str | None]:
    from app.payloads.wordlist_loader import resolve_bruteforce_paths

    return resolve_bruteforce_paths(
        settings.credential_usernames_path,
        settings.credential_passwords_path,
    )


def build_credential_pairs(
    usernames: list[str],
    passwords: list[str],
    *,
    max_usernames: int,
    max_passwords_per_user: int,
    max_total: int,
) -> list[tuple[str, str]]:
    """Cartesian product with caps: users first, passwords in file order."""
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    user_cap = max_usernames if max_usernames > 0 else len(usernames)
    pw_cap = max_passwords_per_user if max_passwords_per_user > 0 else len(passwords)
    total_cap = max_total if max_total > 0 else len(usernames) * len(passwords) + 1

    for user in usernames[:user_cap]:
        for password in passwords[:pw_cap]:
            key = (user, password)
            if key in seen:
                continue
            seen.add(key)
            pairs.append(key)
            if len(pairs) >= total_cap:
                return pairs
    return pairs
