"""Resolve username/password wordlist paths for credential brute (full vs top-500)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from app.config import get_settings
from app.payloads.wordlist_loader import (
    CREDENTIAL_PASSWORDS_FILE,
    CREDENTIAL_PASSWORDS_TOP_FILE,
    CREDENTIAL_USERNAMES_FILE,
    CREDENTIAL_USERNAMES_TOP_FILE,
    wordlists_root,
)

CredentialWordlistMode = Literal["full", "top500"]


def resolve_credential_wordlist_mode(config: dict | None) -> CredentialWordlistMode:
    cfg = config or {}
    explicit = cfg.get("credential_wordlist_mode")
    if explicit in ("full", "top500"):
        return explicit
    if cfg.get("credential_full_wordlist"):
        return "full"
    return "top500"


def resolve_credential_paths(config: dict | None) -> tuple[str | None, str | None, CredentialWordlistMode]:
    """Return (usernames_path, passwords_path, mode)."""
    from app.scanners.wordlists import default_credential_paths

    settings = get_settings()
    mode = resolve_credential_wordlist_mode(config)
    cfg = config or {}

    user_path = cfg.get("credential_usernames_path") or settings.credential_usernames_path
    pass_path = cfg.get("credential_passwords_path") or settings.credential_passwords_path

    if mode == "top500":
        user_path = (
            cfg.get("credential_usernames_top_path")
            or settings.credential_usernames_top_path
            or _default_top_path(CREDENTIAL_USERNAMES_TOP_FILE, CREDENTIAL_USERNAMES_FILE)
        )
        pass_path = (
            cfg.get("credential_passwords_top_path")
            or settings.credential_passwords_top_path
            or _default_top_path(CREDENTIAL_PASSWORDS_TOP_FILE, CREDENTIAL_PASSWORDS_FILE)
        )
    else:
        if not user_path or not pass_path:
            user_path, pass_path = default_credential_paths()

    return user_path, pass_path, mode


def _default_top_path(top_name: str, fallback_name: str) -> str | None:
    root = wordlists_root()
    top = root / top_name
    if top.is_file():
        return str(top)
    fb = root / fallback_name
    return str(fb) if fb.is_file() else None


def credential_wordlist_stats() -> dict:
    """Line counts and analysis path for scan options API."""
    root = wordlists_root()
    out: dict = {"modes": {"top500": {}, "full": {}}}
    for mode, pw_file, user_file in (
        ("full", CREDENTIAL_PASSWORDS_FILE, CREDENTIAL_USERNAMES_FILE),
        ("top500", CREDENTIAL_PASSWORDS_TOP_FILE, CREDENTIAL_USERNAMES_TOP_FILE),
    ):
        for kind, name in (("passwords", pw_file), ("usernames", user_file)):
            p = root / name
            if p.is_file():
                lines = sum(1 for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
                out["modes"][mode][kind] = {"file": name, "lines": lines, "path": str(p)}
            else:
                out["modes"][mode][kind] = {"file": name, "exists": False, "path": str(p)}
    analysis = root / "credential_analysis.json"
    out["analysis_json"] = str(analysis) if analysis.is_file() else None
    if analysis.is_file():
        import json

        try:
            data = json.loads(analysis.read_text(encoding="utf-8"))
            out["analysis_summary"] = {
                "passwords_total": data.get("passwords", {}).get("total"),
                "users_total": data.get("users", {}).get("total"),
                "top20_passwords": data.get("passwords", {}).get("top20_by_composite_score"),
                "top20_users": data.get("users", {}).get("top20_by_composite_score"),
            }
        except json.JSONDecodeError:
            pass
    return out
