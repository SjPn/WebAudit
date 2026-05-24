"""WEBAUDIT-Red configuration."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class RedSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env", "red/.env"),
        env_prefix="RED_",
        extra="ignore",
    )

    app_name: str = "WEBAUDIT-Red"
    host: str = "0.0.0.0"
    port: int = 8100
    debug: bool = False

    # Authorization
    authorization_file: Path | None = Field(default=None, description="Path to signed auth text")
    require_authorization: bool = False

    # Sandbox (Kali container name on docker network)
    sandbox_container: str = "webaudit-red-sandbox"
    sandbox_exec_timeout: int = 120
    allow_network_in_sandbox: bool = True

    # Main WEBAUDIT API bridge
    webaudit_api_url: str = "http://localhost:8000"
    webaudit_api_prefix: str = "/api/v1"

    # LLM
    ai_provider: str = "openai"  # openai | ollama
    openai_api_key: str | None = None
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str | None = None
    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "llama3.2"
    max_agent_turns: int = 25

    # Autonomous engagement (Phase A)
    autonomous_poll_seconds: int = 5
    autonomous_scan_timeout_seconds: int = 3600
    autonomous_llm_report: bool = True

    # MCP
    mcp_enabled: bool = False
    mcp_servers_json: str = "[]"  # JSON list of {name, command, args}

    # Audit
    audit_dir: Path = Path("./data/red-audit")
    engagements_dir: Path = Path("./data/red-engagements")

    # Safety
    blocked_commands: list[str] = Field(
        default_factory=lambda: [
            "rm -rf /",
            "mkfs",
            ":(){ :|:& };:",
            "shutdown",
            "reboot",
            "halt",
        ]
    )


@lru_cache
def get_settings() -> RedSettings:
    return RedSettings()
