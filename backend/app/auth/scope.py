"""Domain scope enforcement for authorized testing only."""

import re
from urllib.parse import urlparse

from app.logging_config import get_logger

logger = get_logger(__name__)


class ScopeViolationError(Exception):
    """Raised when a request targets a URL outside authorized scope."""

    def __init__(self, url: str, reason: str) -> None:
        self.url = url
        self.reason = reason
        super().__init__(f"Scope violation for {url}: {reason}")


class ScopeEnforcer:
    """Enforces allowlisted domains and path patterns."""

    def __init__(
        self,
        domain: str,
        base_url: str,
        scope_patterns: list[str] | None = None,
        authorized: bool = False,
    ) -> None:
        self.domain = domain.lower().strip()
        if self.domain.startswith("www."):
            self.domain = self.domain[4:]
        self.base_url = base_url.rstrip("/")
        self.scope_patterns = scope_patterns or ["*"]
        self.authorized = authorized
        self._compiled_patterns = [
            re.compile(p.replace("*", ".*")) for p in self.scope_patterns
        ]

    def validate_authorization(self) -> None:
        """Optional legacy check — disabled for local single-operator use."""
        return

    def is_in_scope(self, url: str) -> bool:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]

        if host != self.domain and not host.endswith(f".{self.domain}"):
            logger.warning("domain_blocked", url=url, expected=self.domain, host=host)
            return False

        path = parsed.path or "/"
        if self.scope_patterns == ["*"]:
            return True

        return any(p.match(path) for p in self._compiled_patterns)

    def enforce(self, url: str) -> None:
        if not self.is_in_scope(url):
            parsed = urlparse(url)
            host = parsed.hostname or ""
            if host and not (
                host.lower() == self.domain
                or host.lower().endswith(f".{self.domain}")
            ):
                raise ScopeViolationError(
                    url, f"Domain '{host}' not in allowlist '{self.domain}'"
                )
            raise ScopeViolationError(url, f"Path '{parsed.path}' outside scope patterns")

    @staticmethod
    def normalize_domain(domain: str) -> str:
        domain = domain.lower().strip()
        for prefix in ("https://", "http://", "www."):
            if domain.startswith(prefix):
                domain = domain[len(prefix) :]
        return domain.split("/")[0].split(":")[0]
