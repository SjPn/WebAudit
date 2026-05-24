"""Safe credential auditing with user-supplied wordlists only."""

from dataclasses import dataclass, field
from pathlib import Path

from app.logging_config import get_logger
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)

LOCKOUT_INDICATORS = [
    "too many attempts",
    "account locked",
    "rate limit",
    "temporarily blocked",
    "captcha",
    "try again later",
]


@dataclass
class CredentialResult:
    url: str
    username: str
    success: bool
    status_code: int
    lockout_detected: bool = False
    evidence: dict = field(default_factory=dict)


class CredentialAuditor:
    """
    Safe credential testing — user wordlists ONLY.
    No stolen/breached credential databases.
    Requires explicit human approval before execution.
    """

    def __init__(
        self,
        http: ScopedHttpClient,
        login_url: str,
        username_field: str = "username",
        password_field: str = "password",
        approved: bool = False,
        rate_limit_delay: float = 2.0,
    ) -> None:
        if not approved:
            raise PermissionError(
                "Credential testing requires explicit human approval. "
                "Set approved=True after manual authorization."
            )
        self.http = http
        self.login_url = login_url
        self.username_field = username_field
        self.password_field = password_field
        self.rate_limit_delay = rate_limit_delay
        self._failed_attempts = 0
        self._lockout = False

    @staticmethod
    def load_wordlist(path: str) -> list[str]:
        """Load user-supplied wordlist from local file only."""
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(f"Wordlist not found: {path}")
        if "breach" in p.name.lower() or "stolen" in p.name.lower():
            raise ValueError("Stolen/breach credential databases are not permitted")
        return [line.strip() for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]

    async def test_credentials(
        self,
        usernames: list[str],
        passwords: list[str],
        max_attempts: int = 10,
    ) -> list[CredentialResult]:
        import asyncio

        results: list[CredentialResult] = []
        attempts = 0

        for username in usernames:
            if self._lockout:
                logger.warning("lockout_detected_stopping")
                break
            for password in passwords:
                if attempts >= max_attempts or self._lockout:
                    break
                attempts += 1
                await asyncio.sleep(self.rate_limit_delay)
                result = await self._try_login(username, password)
                results.append(result)
                if result.lockout_detected:
                    self._lockout = True
                    break

        return results

    async def _try_login(self, username: str, password: str) -> CredentialResult:
        data = {self.username_field: username, self.password_field: password}
        try:
            resp = await self.http.post(self.login_url, data=data)
            body_lower = resp.text.lower()
            lockout = any(ind in body_lower for ind in LOCKOUT_INDICATORS)
            if lockout:
                self._lockout = True

            success = resp.status_code in (200, 302) and not lockout and any(
                s in body_lower for s in ("dashboard", "welcome", "logout", "profile")
            ) or (
                resp.status_code == 302
                and "login" not in (resp.headers.get("location") or "").lower()
            )

            return CredentialResult(
                url=self.login_url,
                username=username,
                success=success,
                status_code=resp.status_code,
                lockout_detected=lockout,
                evidence={"location": resp.headers.get("location")},
            )
        except Exception as e:
            return CredentialResult(
                url=self.login_url,
                username=username,
                success=False,
                status_code=0,
                evidence={"error": str(e)},
            )
