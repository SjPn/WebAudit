"""Pydantic API schemas."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_validator


class AuthorizationAck(BaseModel):
    acknowledged: bool = True
    authorization_text: str = Field(
        ...,
        min_length=20,
        description="Signed authorization statement",
    )
    actor: str = "operator"


class ScanModulesConfig(BaseModel):
    recon: bool = True
    dir_discovery: bool = True
    waf_detect: bool = True
    crawl: bool = True
    secrets: bool = True
    security: bool = True
    policy: bool = True
    api_checks: bool = True
    extended: bool = True
    active: bool = True
    fuzz: bool = True
    browser: bool = False
    safe_mode: bool = True
    confirmed_only: bool = False
    auth_enabled: bool = False
    auth_login_url: str | None = None
    auth_username: str | None = None
    auth_password: str | None = None
    auth_bearer: str | None = None


class AuthRoleConfig(BaseModel):
    """Multi-role session (CyberStrike HackBrowser-style)."""
    name: str = Field(..., min_length=1, max_length=64)
    username: str | None = None
    password: str | None = None
    bearer: str | None = None
    cookies: dict[str, str] | None = None
    login_url: str | None = None


class TargetCreate(BaseModel):
    """Create target from full URL or domain + base_url."""
    url: str | None = Field(default=None, description="https://example.com — preferred")
    domain: str | None = Field(default=None, min_length=3, max_length=255)
    base_url: str | None = Field(default=None, min_length=8, max_length=2048)
    scope_patterns: list[str] = Field(default_factory=lambda: ["*"])
    safe_mode: bool = True
    rate_limit_rps: float = Field(default=2.0, ge=0.1, le=10.0)


class QuickScanRequest(BaseModel):
    url: str = Field(..., min_length=8, description="Target URL, e.g. https://example.com")
    modules: ScanModulesConfig = Field(default_factory=ScanModulesConfig)
    scan_instruction: str | None = Field(
        default=None,
        max_length=4000,
        description="Custom focus for this scan (passed to AI and activity log)",
    )
    methodology_phases: list[str] | None = Field(
        default=None,
        description="Optional subset of methodology phase ids; empty = all",
    )
    threat_types: list[str] = Field(
        default_factory=lambda: [
            "xss", "sqli", "ssti", "ssrf", "path_traversal", "lfi", "open_redirect",
            "csrf", "cors", "idor", "auth_bypass",
        ],
        description="Payload categories for fuzzing",
    )
    auth_roles: list[AuthRoleConfig] | None = Field(
        default=None,
        description="Optional multi-role credentials for session context mapping",
    )


class TargetUpdate(BaseModel):
    scope_patterns: list[str] | None = None
    safe_mode: bool | None = None
    manual_approval: bool | None = None
    rate_limit_rps: float | None = None
    authorized: bool | None = None
    authorization_text: str | None = None


class TargetResponse(BaseModel):
    id: str
    domain: str
    base_url: str
    scope_patterns: list[str]
    authorized: bool
    authorization_text: str | None
    authorized_at: datetime | None
    safe_mode: bool
    manual_approval: bool
    rate_limit_rps: float
    created_at: datetime

    model_config = {"from_attributes": True}


class ScanCreate(BaseModel):
    target_id: str
    config: dict[str, Any] = Field(default_factory=dict)
    modules: ScanModulesConfig | None = None
    threat_types: list[str] | None = None


class ScanResponse(BaseModel):
    id: str
    target_id: str
    status: str
    phases: dict
    config: dict
    progress_percent: float
    current_phase: str | None
    emergency_stopped: bool
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None

    model_config = {"from_attributes": True}

    @field_validator("status", mode="before")
    @classmethod
    def coerce_status(cls, v: object) -> str:
        return getattr(v, "value", v) if v is not None else "pending"


class EndpointResponse(BaseModel):
    id: str
    url: str
    method: str
    content_type: str | None
    parameters: dict
    forms: list
    discovered_via: str
    tags: list

    model_config = {"from_attributes": True}


class FindingResponse(BaseModel):
    id: str
    scan_id: str
    endpoint_id: str | None
    title: str
    severity: str
    category: str
    cvss_score: float | None
    description: str
    evidence: dict
    reproduction_steps: list
    false_positive: bool
    ai_analysis: str | None
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingUpdate(BaseModel):
    false_positive: bool | None = None
    ai_analysis: str | None = None


class ManualFollowupSection(BaseModel):
    title: str
    items: list[str]


class ManualFollowupResponse(BaseModel):
    sections: list[ManualFollowupSection]
    items: list[str]
    summary: str


class EventExplainResponse(BaseModel):
    explanation: str
    sources: list[dict[str, str]] = Field(default_factory=list)
    model: str | None = None


class TransactionResponse(BaseModel):
    id: str
    request_method: str
    request_url: str
    request_headers: dict
    request_body: str | None
    response_status: int | None
    response_headers: dict
    response_body: str | None
    payload_used: str | None
    timing_ms: float | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AINoteResponse(BaseModel):
    id: str
    agent_type: str
    content: str
    metadata: dict = Field(alias="metadata_")
    created_at: datetime

    model_config = {"from_attributes": True, "populate_by_name": True}


class CredentialTestRequest(BaseModel):
    login_url: str
    username_field: str = "username"
    password_field: str = "password"
    wordlist_path: str
    usernames: list[str] = Field(default_factory=lambda: ["admin"])
    approved: bool = False
    max_attempts: int = Field(default=5, le=20)


class ScanApproval(BaseModel):
    approved: bool = True
    action: str = "credential_test"


class ScanEventResponse(BaseModel):
    id: str
    scan_id: str
    event_type: str
    level: str
    message: str
    detail: dict
    created_at: datetime

    model_config = {"from_attributes": True}
