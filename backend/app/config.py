"""Application configuration."""

import json
from functools import lru_cache
from typing import Any, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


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
    max_crawl_depth: int = 5
    max_pages_per_scan: int = 500
    request_timeout_seconds: float = 30.0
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
    credential_max_usernames: int = 50
    credential_max_passwords_per_user: int = 80
    credential_max_attempts_safe: int = 30
    credential_max_attempts_full: int = 800

    cors_origins: list[str] = Field(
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

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Any) -> list[str]:
        if isinstance(v, list):
            return v
        if isinstance(v, str):
            raw = v.strip()
            if raw.startswith("["):
                return json.loads(raw)
            return [o.strip() for o in raw.split(",") if o.strip()]
        return v
    max_fuzz_payloads_per_param: int = 160

    vault_path: str = Field(
        default="E:/Other/PenTest/Vault",
        description="Obsidian Vault root for RAG index build script",
    )
    rag_index_path: str = Field(
        default="../data/knowledge/rag_index.json",
        description="Prebuilt Vault chunk index (run build_vault_rag_index.py)",
    )
    rag_enabled: bool = True

    enable_oob_default: bool = True
    enable_nuclei_default: bool = False
    oob_servers: list[str] = Field(default_factory=lambda: [
        "https://oast.pro",
        "https://oast.live",
        "https://oast.site",
    ])
    nuclei_severity: str = "critical,high,medium"
    nuclei_timeout_seconds: int = 300

    def ai_enabled(self) -> bool:
        if self.ai_provider == "ollama":
            return True
        if self.ai_provider == "openai" and bool(self.openai_api_key):
            return True
        return False


@lru_cache
def get_settings() -> Settings:
    return Settings()
