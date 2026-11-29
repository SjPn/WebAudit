"""Regex patterns for secret discovery."""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretPattern:
    name: str
    pattern: re.Pattern[str]
    severity: str


class SecretPatterns:
    PATTERNS: list[SecretPattern] = [
        SecretPattern(
            "AWS Access Key",
            re.compile(r"AKIA[0-9A-Z]{16}"),
            "critical",
        ),
        SecretPattern(
            "AWS Secret Key",
            re.compile(r"(?i)aws[_\s]?secret[_\s]?(?:access[_\s]?)?key['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}"),
            "critical",
        ),
        SecretPattern(
            "Stripe Secret",
            re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
            "critical",
        ),
        SecretPattern(
            "Stripe Publishable",
            re.compile(r"pk_live_[0-9a-zA-Z]{24,}"),
            "high",
        ),
        SecretPattern(
            "JWT Token",
            re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
            "high",
        ),
        SecretPattern(
            "Generic API Key",
            re.compile(r"(?i)(?:api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9_\-]{16,}"),
            "high",
        ),
        SecretPattern(
            "Firebase",
            re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
            "high",
        ),
        SecretPattern(
            "Private Key",
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
            "critical",
        ),
        SecretPattern(
            "GitHub Token",
            re.compile(r"ghp_[A-Za-z0-9]{36}"),
            "critical",
        ),
        SecretPattern(
            "Slack Token",
            re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}"),
            "high",
        ),
        SecretPattern(
            "Credit Card",
            re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
            "high",
        ),
        SecretPattern(
            "US SSN",
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            "high",
        ),
        SecretPattern(
            "Email (PII)",
            re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b"),
            "medium",
        ),
    ]

    SENSITIVE_PATHS = [
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.env.test",
        "/.env.dev",
        "/.git/HEAD",
        "/.git/config",
        "/.gitignore",
        "/.npmrc",
        "/.netrc",
        "/.htpasswd",
        "/backup.sql",
        "/backup.zip",
        "/db.sql",
        "/config.php.bak",
        "/wp-config.php.bak",
        "/.DS_Store",
        "/web.config",
        "/application.yml",
        "/application.properties",
        "/appsettings.json",
        "/docker-compose.yml",
        "/error.log",
        "/debug.log",
        "/access.log",
        "/phpinfo.php",
        "/server-status",
        "/.aws/credentials",
        "/debug/default/view",
        "/actuator/env",
        "/swagger.json",
        "/api-docs",
        "/app.js.map",
        "/main.js.map",
        "/assets/index.js.map",
        "/graphql",
        "/graphiql",
    ]

    ADMIN_PATHS = [
        "/admin",
        "/administrator",
        "/wp-admin",
        "/wp-login.php",
        "/login",
        "/dashboard",
        "/manager",
        "/console",
        "/phpmyadmin",
    ]

    @classmethod
    def scan_content(cls, content: str) -> list[dict[str, str]]:
        findings: list[dict[str, str]] = []
        for sp in cls.PATTERNS:
            for match in sp.pattern.finditer(content):
                findings.append({
                    "type": sp.name,
                    "severity": sp.severity,
                    "match": match.group()[:80],
                    "position": str(match.start()),
                })
        return findings
