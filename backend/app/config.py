"""Application configuration."""

import json
from functools import lru_cache
from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


def _parse_cors_origins(v: Any) -> list[str]:
    """Accept *, CSV, or JSON list — without EnvSettingsSource json.loads crash."""
    if isinstance(v, list):
        out = [str(x).strip() for x in v if str(x).strip()]
        return out or ["*"]
    if v is None:
        return ["*"]
    raw = str(v).strip().strip("'").strip('"')
    if not raw or raw == "*":
        return ["*"]
    if raw.startswith("["):
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return ["*"]
        if isinstance(parsed, list):
            out = [str(x).strip() for x in parsed if str(x).strip()]
            return out or ["*"]
        return [str(parsed).strip()]
    return [o.strip() for o in raw.split(",") if o.strip()] or ["*"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "WEBAUDIT"
    debug: bool = False
    api_prefix: str = "/api/v1"

    database_url: str = Field(
        default="sqlite+aiosqlite:///./webaudit.db",
        description="Async database URL",
    )

    redis_url: str | None = Field(default=None, description="Optional Redis URL")

    secret_key: str = Field(default="change-me-in-production-use-openssl-rand")
    access_token_expire_minutes: int = 60

    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str | None = Field(
        default=None,
        description="Custom OpenAI-compatible API base (OpenRouter, Azure, etc.)",
    )
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    ollama_rag_model: str | None = Field(
        default=None,
        description="Model for RAG explain + vuln/report agents (7B recommended). Falls back to OLLAMA_MODEL.",
    )
    ollama_max_findings: int = Field(
        default=4,
        description="Max findings sent to LLM per scan (lower for large local models)",
    )
    ai_provider: Literal["openai", "ollama", "none"] = "none"

    default_rate_limit_rps: float = 2.0
    scan_stale_hours: float = Field(
        default=6.0,
        description="Running/pending scans older than this are marked error by watchdog",
    )
    max_crawl_depth: int = 5
    max_pages_per_scan: int = 500
    request_timeout_seconds: float = 30.0
    http_verify_tls: bool = Field(
        default=True,
        description=(
            "Verify target TLS certificates. Keep enabled by default; disable only "
            "for authorized testing of targets with an incomplete certificate chain."
        ),
    )
    safe_mode_default: bool = True
    manual_approval_default: bool = False

    screenshots_dir: str = "./data/screenshots"
    reports_dir: str = "./data/reports"
    report_logo_path: str | None = Field(
        default=None,
        description="Optional PNG/JPG logo for PDF reports",
    )
    har_dir: str = "./data/har"
    wordlists_dir: str = "./data/wordlists"
    credential_usernames_path: str | None = Field(
        default=None,
        description="Local file with one username per line (e.g. E:/user.txt)",
    )
    credential_passwords_path: str | None = Field(
        default=None,
        description="Local file with one password per line (e.g. E:/passwords.txt)",
    )
    credential_passwords_top_path: str | None = Field(
        default=None,
        description="Top-N breach passwords (default data/wordlists/passwords-top500.txt)",
    )
    credential_usernames_top_path: str | None = Field(
        default=None,
        description="Top-N logins (default data/wordlists/users-top150.txt)",
    )
    credential_wordlist_mode_default: str = Field(
        default="top500",
        description="Default spray size: top500 or full",
    )
    credential_max_usernames: int = 500
    credential_max_passwords_per_user: int = Field(
        default=0,
        description="Passwords per username (0 = entire passwords.txt)",
    )
    credential_max_attempts_safe: int = 200
    credential_max_attempts_top500: int = Field(
        default=500,
        description="Max login pairs in top500 wordlist mode (not users×passwords)",
    )
    credential_max_usernames_top500: int = Field(
        default=10,
        description="Max usernames to spray in top500 mode (passwords spread across them)",
    )
    credential_max_attempts_full: int = Field(
        default=0,
        description="Max login pairs built (0 = unlimited, bounded by users×passwords)",
    )
    credential_full_wordlist_default: bool = Field(
        default=True,
        description="When credential_brute module runs without safe_mode, use full wordlists",
    )

    # NoDecode: plain "*" must not be json.loads'd by pydantic-settings (Coolify crash).
    cors_origins: Annotated[list[str], NoDecode, BeforeValidator(_parse_cors_origins)] = Field(
        default_factory=lambda: [
            "http://localhost:4000",
            "http://127.0.0.1:4000",
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ]
    )
    # Allow any localhost port in development (fixes Hyper-V reserved ports)
    cors_allow_localhost_regex: bool = True

    enable_credential_testing: bool = False

    discord_webhook: str | None = Field(default=None, description="Discord webhook URL for alerts")
    discord_min_severity: str = Field(default="high", description="Minimum severity for Discord alerts")
    soar_webhook: str | None = Field(default=None, description="SOAR/generic JSON webhook for structured alerts")
    telegram_bot_token: str | None = Field(default=None, description="Telegram bot token for ASM alerts")
    telegram_chat_id: str | None = Field(default=None, description="Telegram chat id for ASM alerts")
    cloudflare_api_token: str | None = Field(default=None, description="Optional Cloudflare API token for one-click HSTS")
    cloudflare_zone_id: str | None = Field(default=None, description="Cloudflare zone id for auto header fixes")
    webhook_confirmed_only: bool = Field(
        default=True,
        description="Only send webhooks for confirmed findings or triage_status=confirmed",
    )
    max_fuzz_payloads_per_param: int = 160
    max_fuzz_payloads_balanced: int = Field(
        default=40,
        description="Payload cap per param for balanced/full-balanced scans",
    )
    fuzz_phase_max_seconds: int = Field(
        default=900,
        description="Hard time budget for fuzz phase (seconds); remaining modules still run",
    )
    active_phase_max_seconds: int = Field(
        default=600,
        description="Hard time budget for active exploit phase (seconds)",
    )
    secrets_phase_max_seconds: int = Field(
        default=180,
        description="Hard time budget for secrets/path probe phase (seconds)",
    )
    nuclei_early_default: bool = Field(
        default=True,
        description="Run Nuclei before fuzz so templates are not starved by long fuzz",
    )
    finding_body_excerpt_max_chars: int = Field(
        default=12_000,
        description="Max characters of exposed file/http body stored in finding evidence",
    )

    vault_path: str = Field(
        default="E:/Other/PenTest/Vault",
        description="Obsidian Vault root for RAG index build script",
    )
    rag_index_path: str = Field(
        default="../data/knowledge/rag_index.json",
        description="Prebuilt Vault chunk index (run build_vault_rag_index.py)",
    )
    rag_enabled: bool = True

    max_concurrent_scans: int = Field(
        default=2,
        description="Max scans running in parallel (queue others until a slot frees)",
    )

    enable_oob_default: bool = True
    enable_nuclei_default: bool = False
    oob_servers: list[str] = Field(default_factory=lambda: [
        "https://oast.pro",
        "https://oast.live",
        "https://oast.site",
    ])
    nuclei_severity: str = "critical,high,medium"
    nuclei_timeout_seconds: int = 90

    infra_sandbox_enabled: bool = Field(
        default=True,
        description="Allow infra tools via Kali docker sandbox (docker-compose.red.yml)",
    )
    infra_sandbox_container: str = Field(
        default="webaudit-red-sandbox",
        description="Container name for docker exec",
    )
    infra_sandbox_timeout: int = 120
    infra_ai_tools_enabled: bool = Field(
        default=True,
        description="Register sandbox_exec/nmap_scan for AI ToolRouter when sandbox enabled",
    )

    def ai_enabled(self) -> bool:
        if self.ai_provider == "ollama":
            return True
        if self.ai_provider == "openai" and bool(self.openai_api_key):
            return True
        return False


@lru_cache
def get_settings() -> Settings:
    return Settings()
