"""Authorization gate for red engagements."""

from pathlib import Path

from webaudit_red.config import get_settings


class AuthorizationError(PermissionError):
    pass


def load_authorization_text(explicit: str | None = None) -> str:
    settings = get_settings()
    if explicit and len(explicit.strip()) >= 20:
        return explicit.strip()

    if settings.authorization_file and settings.authorization_file.exists():
        text = settings.authorization_file.read_text(encoding="utf-8").strip()
        if len(text) >= 20:
            return text

    if not settings.require_authorization:
        return (explicit or "").strip() or "Personal use — authorization check disabled."

    raise AuthorizationError(
        "Authorization required: set RED_AUTHORIZATION_FILE or pass authorization_text (min 20 chars). "
        "See red/DISCLAIMER.md"
    )
