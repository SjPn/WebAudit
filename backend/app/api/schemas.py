"""Pydantic API schemas."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, field_serializer, field_validator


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
    cache_audit: bool = True
    security: bool = True
    policy: bool = True
    api_checks: bool = True
    extended: bool = True
    active: bool = True
    credential_brute: bool = False
    credential_wordlist: str = Field(
        default="top500",
        description="Credential spray: top500 (fast) or full (~10k passwords)",
    )
    infra: bool = False
    fuzz: bool = True
    browser: bool = False
    safe_mode: bool = True
    confirmed_only: bool = False
    auth_enabled: bool = False
    auth_login_url: str | None = None
    auth_username: str | None = None
    auth_password: str | None = None
    auth_bearer: str | None = None

    @field_validator("credential_wordlist", mode="before")
    @classmethod
    def normalize_credential_wordlist(cls, v: Any) -> str:
        if v in (None, "", "top500", "top-500", "500"):
            return "top500"
        if v in ("full", "all", "10k", "10000"):
            return "full"
        return "top500"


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
    client_name: str | None = None
    environment: str | None = Field(default=None, description="prod | staging | dev")
    business_context: str | None = None
    scope_notes: str | None = None
    roe_restrictions: str | None = None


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
    config: dict | None = Field(
        default=None,
        description="Extra scan config keys (e.g. verify_tls=false for expired lab TLS)",
    )


class TargetUpdate(BaseModel):
    scope_patterns: list[str] | None = None
    safe_mode: bool | None = None
    manual_approval: bool | None = None
    rate_limit_rps: float | None = None
    authorized: bool | None = None
    authorization_text: str | None = None
    client_name: str | None = None
    environment: str | None = None
    business_context: str | None = None
    scope_notes: str | None = None
    roe_restrictions: str | None = None


class TargetBulkDeleteRequest(BaseModel):
    ids: list[str] | None = Field(default=None, description="Explicit target ids to delete")
    unauthorized_only: bool = Field(
        default=True,
        description="Only delete targets not marked authorized",
    )
    without_scans_only: bool = Field(
        default=True,
        description="Skip targets that already have scan history",
    )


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
    client_name: str | None = None
    environment: str | None = None
    business_context: str | None = None
    scope_notes: str | None = None
    roe_restrictions: str | None = None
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
    target_url: str | None = None
    target_domain: str | None = None
    status: str
    phases: dict
    config: dict
    progress_percent: float
    current_phase: str | None
    emergency_stopped: bool
    hidden: bool = False
    deleted_at: datetime | None = None
    started_at: datetime | None
    completed_at: datetime | None
    error_message: str | None
    stale: bool = False
    coverage: dict[str, Any] | None = None

    model_config = {"from_attributes": True}

    @field_validator("status", mode="before")
    @classmethod
    def coerce_status(cls, v: object) -> str:
        return getattr(v, "value", v) if v is not None else "pending"


class ScanManageUpdate(BaseModel):
    hidden: bool | None = None


class ReportFileInfo(BaseModel):
    format: str
    filename: str
    size_bytes: int
    created_at: datetime | None = None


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


class FindingGuidanceRef(BaseModel):
    label: str
    url: str


class FindingGuidanceBlock(BaseModel):
    title_ru: str | None = None
    impact_ru: str | None = None
    consequences_ru: str | None = None
    prevalence_ru: str | None = None
    remediation_steps: list[str] = Field(default_factory=list)
    references: list[FindingGuidanceRef] = Field(default_factory=list)


class RemediationFixOption(BaseModel):
    title: str
    description: str
    use_case: str = ""
    commands: list[str] = Field(default_factory=list)
    effort: str = "medium"
    owner_role: str = ""
    quick_win: bool = False


class FindingRemediationBlock(BaseModel):
    caring_intro: str = ""
    why_we_report: str = ""
    client_message: str = ""
    priority_ru: str = ""
    sla_ru: str = ""
    executive_summary_ru: str = ""
    suggested_assignee: str = ""
    fix_options: list[RemediationFixOption] = Field(default_factory=list)
    guidance_title: str | None = None
    retest_hint: str = ""
    next_steps_for_client: list[str] = Field(default_factory=list)


class FindingDuplicateGroup(BaseModel):
    group_key: str
    count: int
    sibling_ids: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    shared_fix_note: str = ""


class FindingGroupSummary(BaseModel):
    group_key: str
    category: str | None = None
    title_pattern: str | None = None
    count: int
    finding_ids: list[str] = Field(default_factory=list)
    severities: list[str] = Field(default_factory=list)
    urls: list[str] = Field(default_factory=list)
    shared_fix_note: str = ""


class ClosureProgress(BaseModel):
    fixed_count: int = 0
    new_count: int = 0
    still_open_count: int = 0
    baseline_count: int = 0
    progress_pct: int = 0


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
    triage_status: str = "open"
    triage_comment: str | None = None
    triage_updated_at: datetime | None = None
    related_finding_ids: list[str] = Field(default_factory=list)
    ai_analysis: str | None
    created_at: datetime

    model_config = {"from_attributes": True}

    @field_serializer("evidence")
    def serialize_evidence(self, evidence: dict) -> dict:
        from app.knowledge.finding_guidance import attach_guidance_to_evidence

        if (evidence or {}).get("guidance"):
            return evidence or {}
        return attach_guidance_to_evidence(self.category, evidence, title=self.title)


class FindingUpdate(BaseModel):
    false_positive: bool | None = None
    ai_analysis: str | None = None
    triage_status: str | None = Field(
        default=None,
        description="open | confirmed | false_positive | needs_client | investigating",
    )
    triage_comment: str | None = None
    related_finding_ids: list[str] | None = None


class ManualFollowupSection(BaseModel):
    title: str
    items: list[str]


class ManualFollowupConcreteStep(BaseModel):
    title: str
    inject_where: str
    expect: str
    payload: str | None = None
    command: str | None = None
    why: str | None = None
    if_not_confirmed: str | None = None
    staging_only: bool | None = None


class FindingConfidence(BaseModel):
    level: str
    reason: str
    why_not_100: str | None = None


class ResponseDiffSnapshot(BaseModel):
    status: int | None = None
    timing_ms: float | None = None
    content_length: int | None = None
    preview: str | None = None


class ResponseDiffDelta(BaseModel):
    timing_ms: float | None = None
    content_length: int | None = None
    status_changed: bool | None = None


class ResponseDiff(BaseModel):
    baseline: dict[str, Any] = Field(default_factory=dict)
    payload_response: dict[str, Any] = Field(default_factory=dict)
    delta: dict[str, Any] = Field(default_factory=dict)


class HttpFindingLink(BaseModel):
    scan_id: str
    transaction_id: str
    label: str


class InfraHint(BaseModel):
    id: str
    title: str
    commands: list[str] = Field(default_factory=list)


class ManualFollowupResponse(BaseModel):
    sections: list[ManualFollowupSection]
    items: list[str]
    summary: str
    context_note: str | None = None
    confidence: FindingConfidence | None = None
    response_diff: ResponseDiff | None = None
    scan_id: str | None = None
    http_link: HttpFindingLink | None = None
    poc_markdown: str | None = None
    burp_request: str | None = None
    concrete_steps: list[ManualFollowupConcreteStep] = Field(default_factory=list)
    methodology_summary: str | None = None
    infra_hints: list[InfraHint] = Field(default_factory=list)
    guidance: FindingGuidanceBlock | None = None
    remediation: FindingRemediationBlock | None = None


class ScanModuleGuideItem(BaseModel):
    module_id: str
    goal: str | None = None
    why: str | None = None
    techniques: list[str] = Field(default_factory=list)
    after_scan_ru: str | None = None


class ScanModuleGuideResponse(BaseModel):
    modules: list[ScanModuleGuideItem] = Field(default_factory=list)


class InfraExecRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=4000)


class InfraToolRequest(BaseModel):
    tool: str = Field(..., description="nmap | nuclei | sqlmap | msf | crackmapexec")
    profile: str | None = Field(default=None, description="nmap: quick | default")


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


class ScanCompareResponse(BaseModel):
    baseline_scan_id: str
    current_scan_id: str
    new_findings: list[dict[str, Any]] = Field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = Field(default_factory=list)
    still_open_findings: list[dict[str, Any]] = Field(default_factory=list)
    severity_changes: list[dict[str, Any]] = Field(default_factory=list)
    triage_changes: list[dict[str, Any]] = Field(default_factory=list)
    unchanged_count: int = 0
    closure_progress: ClosureProgress | None = None
    summary: str = ""


class AttackChainStep(BaseModel):
    finding_id: str | None = None
    category: str | None = None
    title: str | None = None
    severity: str | None = None


class AttackChainResponse(BaseModel):
    name: str
    steps: list[AttackChainStep] = Field(default_factory=list)
    narrative: str = ""
    linked_ids: list[str] | None = None


class ReportMarkdownResponse(BaseModel):
    executive: str
    technical: str
    combined: str
    client_pack: str | None = None
    coverage: dict[str, Any] | None = None


class SocPlaybookStep(BaseModel):
    title: str
    action: str
    siem_hint: str = ""
    expect: str = ""


class SocBundleResponse(BaseModel):
    confidence: FindingConfidence
    observables: dict[str, Any]
    soc_playbook: dict[str, Any]
    mitre: dict[str, Any]
    asset_context: dict[str, Any] | None = None
    har_replay: dict[str, str] | None = None
