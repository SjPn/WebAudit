/**
 * Browser API base.
 * - unset / localhost → http://127.0.0.1:8000 (dev)
 * - NEXT_PUBLIC_API_URL=relative or empty string → same-origin `/api/...` (Coolify / reverse proxy)
 * - otherwise absolute API URL
 */
function resolveApiBase(): string {
  const raw = process.env.NEXT_PUBLIC_API_URL;
  if (raw === "relative" || raw === "/") return "";
  if (raw === "") return "";
  return (raw || "http://127.0.0.1:8000").replace(/\/$/, "");
}

export const API_BASE = resolveApiBase();

export function apiBase(): string {
  return API_BASE;
}

function formatApiError(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail.map((e) => (e as { msg?: string }).msg || String(e)).join("; ");
  }
  return JSON.stringify(detail);
}

async function fetchApi<T>(
  path: string,
  options?: RequestInit & { timeoutMs?: number }
): Promise<T> {
  const { timeoutMs, ...fetchOpts } = options ?? {};
  const controller = timeoutMs ? new AbortController() : undefined;
  const timer =
    controller &&
    setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(`${apiBase()}${path}`, {
      ...fetchOpts,
      signal: controller?.signal,
      headers: { "Content-Type": "application/json", ...fetchOpts?.headers },
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(formatApiError(err.detail) || `HTTP ${res.status}`);
    }
    if (res.status === 204) return undefined as T;
    return res.json();
  } catch (e) {
    if (e instanceof Error && e.name === "AbortError") {
      throw new Error(
        `Таймаут ответа ${API_BASE}${path}. API перегружен или не отвечает — подождите или перезапустите uvicorn.`
      );
    }
    if (e instanceof TypeError) {
      throw new Error(
        `Нет связи с ${API_BASE}. Проверьте, что uvicorn слушает :8000 (тот же хост: 127.0.0.1 или localhost).`
      );
    }
    throw e;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function downloadBlob(path: string, filename: string): Promise<void> {
  const res = await fetch(`${apiBase()}${path}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(formatApiError(err.detail) || `HTTP ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export interface Target {
  id: string;
  domain: string;
  base_url: string;
  scope_patterns: string[];
  authorized: boolean;
  safe_mode: boolean;
  manual_approval: boolean;
  rate_limit_rps: number;
  client_name?: string | null;
  environment?: string | null;
  business_context?: string | null;
  scope_notes?: string | null;
  roe_restrictions?: string | null;
  created_at: string;
}

export interface Scan {
  id: string;
  target_id: string;
  target_url?: string | null;
  target_domain?: string | null;
  status: string;
  progress_percent: number;
  current_phase: string | null;
  emergency_stopped: boolean;
  hidden?: boolean;
  deleted_at?: string | null;
  phases: Record<string, unknown>;
  config: Record<string, unknown>;
  started_at: string | null;
  completed_at: string | null;
  error_message: string | null;
  stale?: boolean;
}

export interface ReportFileInfo {
  format: string;
  filename: string;
  size_bytes: number;
  created_at: string | null;
}

export interface Finding {
  id: string;
  scan_id: string;
  title: string;
  severity: string;
  category: string;
  cvss_score: number | null;
  description: string;
  evidence: Record<string, unknown>;
  reproduction_steps: string[];
  false_positive: boolean;
  triage_status?: string;
  triage_comment?: string | null;
  triage_updated_at?: string | null;
  related_finding_ids?: string[];
  ai_analysis: string | null;
  created_at: string;
}

export interface Endpoint {
  id: string;
  url: string;
  method: string;
  tags: string[];
  discovered_via: string;
}

export interface AINote {
  id: string;
  agent_type: string;
  content: string;
  created_at: string;
}

export interface AIAnalysisStatus {
  status: "idle" | "running" | "completed" | "error" | "started";
  step?: string;
  detail?: string;
  progress?: number;
  findings_done?: number;
  findings_total?: number;
  error?: string | null;
  ai_enabled?: boolean;
  model?: string;
  provider?: string;
  message?: string;
}

export interface HttpTransaction {
  id: string;
  request_method: string;
  request_url: string;
  request_body: string | null;
  response_status: number | null;
  response_body: string | null;
  payload_used: string | null;
  timing_ms: number | null;
}

export interface ScanEvent {
  id: string;
  scan_id: string;
  event_type: string;
  level: string;
  message: string;
  detail: Record<string, unknown>;
  created_at: string;
}

export interface PlaybookCommand {
  source: string;
  tool: string;
  command: string;
}

export interface ScanOptions {
  modules: Record<string, string>;
  threat_types: Record<string, string>;
  threat_tooltips?: Record<string, string>;
  methodology_phases?: Record<string, string>;
  methodology_checklist?: {
    sections: { title: string; items: string[] }[];
    source?: string | null;
  };
  playbooks?: {
    count: number;
    samples: {
      curl?: PlaybookCommand[];
      ffuf?: PlaybookCommand[];
      sqlmap?: PlaybookCommand[];
    };
  };
  wordlists?: Record<string, unknown>;
  credential_wordlists?: {
    modes?: {
      top500?: { passwords?: { lines?: number }; usernames?: { lines?: number } };
      full?: { passwords?: { lines?: number }; usernames?: { lines?: number } };
    };
    analysis_summary?: {
      passwords_total?: number;
      users_total?: number;
      top20_passwords?: { password: string; score: number }[];
      top20_users?: { username: string; score: number }[];
    };
  };
  infra?: {
    sandbox_enabled: boolean;
    sandbox_available: boolean;
    container: string;
    hint?: string | null;
    domains: { id: string; title: string; commands?: string[] }[];
    tools?: Record<string, boolean>;
  };
  nuclei?: { available: boolean; runner?: string };
  playwright?: { available: boolean };
  module_requirements?: Record<
    string,
    {
      requires: string;
      label_ru: string;
      hint_ru: string;
      ok: boolean;
      enabled_on_server?: boolean;
    }
  >;
  ai?: {
    provider: string;
    configured: boolean;
    reachable: boolean;
    model?: string;
    features_ru?: string[];
    hint_ru?: string | null;
  };
}

export interface QuickScanPayload {
  url: string;
  scan_instruction?: string | null;
  methodology_phases?: string[] | null;
  modules: {
    recon: boolean;
    dir_discovery: boolean;
    waf_detect: boolean;
    crawl: boolean;
    secrets: boolean;
    cache_audit: boolean;
    security: boolean;
    policy: boolean;
    api_checks: boolean;
    extended: boolean;
    active: boolean;
    credential_brute?: boolean;
    credential_wordlist?: "top500" | "full";
    infra?: boolean;
    fuzz: boolean;
    browser: boolean;
    safe_mode: boolean;
    confirmed_only: boolean;
    auth_enabled: boolean;
    auth_login_url?: string | null;
    auth_username?: string | null;
    auth_password?: string | null;
    auth_bearer?: string | null;
  };
  threat_types: string[];
  auth_roles?: Array<{
    name: string;
    username?: string | null;
    password?: string | null;
    bearer?: string | null;
    login_url?: string | null;
  }> | null;
  config?: Record<string, unknown>;
}

export type ScanReadiness = {
  verdict: string;
  client_sleep_ok: boolean;
  deep_audit_ready: boolean;
  assurance_mode?: boolean;
  min_score?: number;
  predicted_coverage?: { score: number; summary?: string; gaps?: unknown[] };
  blockers?: { id: string; severity?: string; title_ru: string; hint_ru?: string }[];
  recommendations?: { id: string; severity?: string; title_ru: string; hint_ru?: string }[];
  manual_remaining?: { id: string; title_ru: string; hint_ru?: string }[];
  client_message_ru?: string;
  fix_actions?: { id: string; modules?: Record<string, boolean>; ui?: string }[];
};

export type SmbHealth = {
  health_score: number;
  risk_level: string;
  risk_ru: string;
  protected_enough: boolean;
  verdict_ru: string;
  disclaimer_ru: string;
  top_actions?: { title_ru: string; why_ru: string; steps_ru: string[] }[];
  owner_actions?: { title_ru: string; why_ru: string; steps_ru: string[] }[];
  counts?: {
    findings_open?: number;
    findings_confirmed?: number;
    findings_in_report?: number;
    by_severity?: Record<string, number>;
    malware_or_blacklist?: number;
    cms_issues?: number;
  };
  coverage?: { score?: number; gaps_count?: number; summary?: string };
  seal?: { eligible?: boolean; label_ru?: string | null; note_ru?: string };
  scan_id?: string;
  target_id?: string;
};

export const api = {
  getScanOptions: () => fetchApi<ScanOptions>("/api/v1/scans/options?lite=1"),
  listTargets: (opts?: { authorized_only?: boolean }) =>
    fetchApi<Target[]>(
      `/api/v1/targets${opts?.authorized_only ? "?authorized_only=true" : ""}`
    ),
  bulkDeleteTargets: (body: {
    ids?: string[];
    unauthorized_only?: boolean;
    without_scans_only?: boolean;
  }) =>
    fetchApi<{ deleted: number; skipped: number }>("/api/v1/targets/bulk-delete", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getTarget: (id: string) => fetchApi<Target>(`/api/v1/targets/${id}`),
  deleteTarget: (id: string) =>
    fetchApi<void>(`/api/v1/targets/${id}`, { method: "DELETE" }),
  updateTarget: (id: string, body: Partial<Target>) =>
    fetchApi<Target>(`/api/v1/targets/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  createTarget: (url: string) =>
    fetchApi<Target>("/api/v1/targets", {
      method: "POST",
      body: JSON.stringify({ url, safe_mode: true }),
    }),
  acknowledgeTarget: (targetId: string, authorizationText: string) =>
    fetchApi(`/api/v1/auth/acknowledge/${targetId}`, {
      method: "POST",
      body: JSON.stringify({
        acknowledged: true,
        authorization_text: authorizationText,
        actor: "operator",
      }),
    }),
  quickScan: (data: QuickScanPayload) =>
    fetchApi<Scan>("/api/v1/scans/quick", { method: "POST", body: JSON.stringify(data) }),
  listScans: (params?: { show_hidden?: boolean; show_deleted?: boolean }) => {
    const q = new URLSearchParams();
    if (params?.show_hidden) q.set("show_hidden", "true");
    if (params?.show_deleted) q.set("show_deleted", "true");
    const qs = q.toString();
    return fetchApi<Scan[]>(`/api/v1/scans${qs ? `?${qs}` : ""}`);
  },
  updateScan: (scanId: string, body: { hidden?: boolean }) =>
    fetchApi<Scan>(`/api/v1/scans/${scanId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteScan: (scanId: string) =>
    fetchApi<void>(`/api/v1/scans/${scanId}`, { method: "DELETE" }),
  restoreScan: (scanId: string) =>
    fetchApi<Scan>(`/api/v1/scans/${scanId}/restore`, { method: "POST" }),
  purgeScan: (scanId: string) =>
    fetchApi<void>(`/api/v1/scans/${scanId}/permanent`, { method: "DELETE" }),
  listScanReports: (scanId: string) =>
    fetchApi<ReportFileInfo[]>(`/api/v1/scans/${scanId}/reports`, { timeoutMs: 15_000 }),
  deleteScanReport: (scanId: string, format: string) =>
    fetchApi<void>(`/api/v1/scans/${scanId}/reports/${format}`, { method: "DELETE" }),
  createScan: (targetId: string, config?: Record<string, unknown>) =>
    fetchApi<Scan>("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify({ target_id: targetId, config: config || {} }),
    }),
  getScan: (id: string) => fetchApi<Scan>(`/api/v1/scans/${id}`, { timeoutMs: 20_000 }),
  stopScan: (id: string) =>
    fetchApi(`/api/v1/scans/${id}/stop`, { method: "POST", timeoutMs: 15_000 }),
  getFindings: (scanId: string) =>
    fetchApi<Finding[]>(`/api/v1/scans/${scanId}/findings`, { timeoutMs: 20_000 }),
  getScanEvents: (scanId: string) =>
    fetchApi<ScanEvent[]>(`/api/v1/scans/${scanId}/events`, { timeoutMs: 20_000 }),
  explainScanEvent: (scanId: string, eventId: string) =>
    fetchApi<{
      explanation: string;
      sources: { source?: string; text?: string; score?: string }[];
      model?: string | null;
    }>(`/api/v1/scans/${scanId}/events/${eventId}/explain`, {
      method: "POST",
      timeoutMs: 120_000,
    }),
  getFindingManualFollowup: (findingId: string, mode: "pentest" | "soc" = "pentest") =>
    fetchApi<{
      sections: { title: string; items: string[] }[];
      items: string[];
      summary: string;
      context_note?: string | null;
      confidence?: { level: string; reason: string; why_not_100?: string } | null;
      response_diff?: {
        baseline?: Record<string, unknown>;
        payload_response?: Record<string, unknown>;
        delta?: Record<string, unknown>;
      } | null;
      scan_id?: string | null;
      http_link?: { scan_id: string; transaction_id: string; label: string } | null;
      poc_markdown?: string | null;
      burp_request?: string | null;
      concrete_steps?: {
        title: string;
        inject_where: string;
        expect: string;
        payload?: string | null;
        command?: string | null;
        why?: string | null;
        if_not_confirmed?: string | null;
        staging_only?: boolean | null;
      }[];
      methodology_summary?: string | null;
      infra_hints?: { id: string; title: string; commands: string[] }[];
      guidance?: {
        title_ru?: string;
        impact_ru?: string;
        consequences_ru?: string;
        prevalence_ru?: string;
        remediation_steps?: string[];
        references?: { label: string; url: string }[];
      };
      remediation?: {
        caring_intro?: string;
        why_we_report?: string;
        client_message?: string;
        priority_ru?: string;
        sla_ru?: string;
        executive_summary_ru?: string;
        suggested_assignee?: string;
        fix_options?: {
          title: string;
          description: string;
          use_case?: string;
          commands?: string[];
          effort?: string;
          owner_role?: string;
          quick_win?: boolean;
        }[];
        retest_hint?: string;
        next_steps_for_client?: string[];
      };
    }>(`/api/v1/findings/${findingId}/manual-followup?mode=${mode}`),
  getFindingRemediation: (findingId: string) =>
    fetchApi<{
      caring_intro?: string;
      why_we_report?: string;
      client_message?: string;
      priority_ru?: string;
      sla_ru?: string;
      executive_summary_ru?: string;
      suggested_assignee?: string;
      fix_options?: {
        title: string;
        description: string;
        use_case?: string;
        commands?: string[];
        effort?: string;
        owner_role?: string;
        quick_win?: boolean;
      }[];
      retest_hint?: string;
      next_steps_for_client?: string[];
    }>(`/api/v1/findings/${findingId}/remediation`),
  getFindingDuplicateGroup: (findingId: string) =>
    fetchApi<{
      group_key: string;
      count: number;
      sibling_ids?: string[];
      urls?: string[];
      shared_fix_note?: string;
    } | null>(`/api/v1/findings/${findingId}/duplicate-group`),
  retestFinding: (findingId: string) =>
    fetchApi<Scan>(`/api/v1/findings/${findingId}/retest`, { method: "POST" }),
  getFindingSoc: (findingId: string) =>
    fetchApi<Record<string, unknown>>(`/api/v1/findings/${findingId}/soc`),
  updateFinding: (
    findingId: string,
    body: {
      triage_status?: string;
      triage_comment?: string | null;
      false_positive?: boolean;
      related_finding_ids?: string[];
      ai_analysis?: string | null;
    }
  ) =>
    fetchApi<Finding>(`/api/v1/findings/${findingId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  compareScans: (scanId: string, baselineScanId: string) =>
    fetchApi<{
      baseline_scan_id: string;
      current_scan_id: string;
      new_findings: (Finding & { closure_status?: string })[];
      resolved_findings: (Finding & { closure_status?: string })[];
      still_open_findings: (Finding & { closure_status?: string })[];
      severity_changes: { title?: string; severity_before?: string; severity_after?: string }[];
      triage_changes: { title?: string; triage_before?: string; triage_after?: string }[];
      unchanged_count: number;
      closure_progress?: {
        fixed_count: number;
        new_count: number;
        still_open_count: number;
        baseline_count: number;
        progress_pct: number;
      };
      summary: string;
    }>(`/api/v1/scans/${scanId}/compare?baseline=${baselineScanId}`),
  getScanFindingGroups: (scanId: string) =>
    fetchApi<
      {
        group_key: string;
        category?: string;
        title_pattern?: string;
        count: number;
        finding_ids: string[];
        severities: string[];
        urls: string[];
        shared_fix_note: string;
      }[]
    >(`/api/v1/scans/${scanId}/finding-groups`),
  getScanAttackChains: (scanId: string) =>
    fetchApi<
      { name: string; narrative: string; steps: { finding_id?: string; title?: string; category?: string }[] }[]
    >(`/api/v1/scans/${scanId}/attack-chains`),
  getScanReportMarkdown: (scanId: string) =>
    fetchApi<{
      executive: string;
      technical: string;
      combined: string;
      client_pack?: string | null;
    }>(`/api/v1/scans/${scanId}/report-markdown`),
  getThreatModel: () =>
    fetchApi<{
      title: string;
      note_ru?: string;
      sections: { id?: string; area?: string; items?: string[] }[];
    }>("/api/v1/scans/threat-model"),
  getScanCoverage: (scanId: string) =>
    fetchApi<{
      score: number;
      summary?: string;
      gaps?: { id?: string; message?: string; label?: string; hint?: string }[];
      checked?: { id?: string; message?: string; label?: string }[];
      assurance?: { stamp_ru?: string; clean_bill_of_health?: boolean };
      client_sleep_ok?: boolean;
    }>(`/api/v1/scans/${scanId}/coverage`),
  postScanReadiness: (body: {
    modules?: Record<string, unknown>;
    threat_types?: string[];
    auth_roles?: unknown[];
    config?: Record<string, unknown>;
    assurance_mode?: boolean;
    check_oob?: boolean;
  }) =>
    fetchApi<ScanReadiness>("/api/v1/scans/readiness", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getSmbHealth: (scanId: string, confirmedOnly = true) =>
    fetchApi<SmbHealth>(
      `/api/v1/smb/scans/${scanId}/health?confirmed_only=${confirmedOnly ? "true" : "false"}`,
      { timeoutMs: 20_000 }
    ),
  getSmbSeal: (scanId: string) =>
    fetchApi<{
      eligible: boolean;
      fresh?: boolean;
      health_score?: number;
      label_ru?: string | null;
      html_snippet?: string | null;
      note_ru?: string;
      disclaimer_ru?: string;
    }>(`/api/v1/smb/scans/${scanId}/seal`, { timeoutMs: 15_000 }),
  smbWizardStart: (body: {
    url: string;
    authorization_note?: string;
    login_url?: string;
    username?: string;
    password?: string;
    second_username?: string;
    second_password?: string;
  }) =>
    fetchApi<{ scan_id: string; target_id: string; status: string }>("/api/v1/smb/wizard/start", {
      method: "POST",
      body: JSON.stringify(body),
      timeoutMs: 60_000,
    }),
  listSmbMonitors: () =>
    fetchApi<
      {
        id: string;
        target_id: string;
        enabled: boolean;
        interval_hours: number;
        notify_email?: string | null;
        last_scan_id?: string | null;
        next_run_at?: string | null;
        last_health_score?: number | null;
      }[]
    >("/api/v1/smb/monitors", { timeoutMs: 15_000 }),
  createSmbMonitor: (body: {
    target_id: string;
    interval_hours?: number;
    notify_email?: string;
    enabled?: boolean;
  }) =>
    fetchApi("/api/v1/smb/monitors", { method: "POST", body: JSON.stringify(body) }),
  deleteSmbMonitor: (id: string) =>
    fetchApi(`/api/v1/smb/monitors/${id}`, { method: "DELETE" }),
  getOwnerRemediation: (findingId: string) =>
    fetchApi<{
      title_ru: string;
      why_ru: string;
      steps_ru: string[];
    }>(`/api/v1/smb/findings/${findingId}/owner-remediation`),

  createRetestScan: (targetId: string, baselineScanId: string, config?: Record<string, unknown>) =>
    fetchApi<Scan>("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify({
        target_id: targetId,
        config: { ...config, retest_from_scan_id: baselineScanId },
      }),
    }),
  getScanModuleGuide: (scanId: string) =>
    fetchApi<{
      modules: {
        module_id: string;
        goal?: string;
        why?: string;
        techniques?: string[];
        after_scan_ru?: string;
      }[];
    }>(`/api/v1/scans/${scanId}/module-guide`),
  infraExec: (scanId: string, command: string) =>
    fetchApi<{ stdout?: string; stderr?: string; error?: string; exit_code?: number }>(
      `/api/v1/scans/${scanId}/infra/exec`,
      { method: "POST", body: JSON.stringify({ command }) }
    ),
  infraTool: (scanId: string, tool: string, profile?: string) =>
    fetchApi<{ stdout?: string; stderr?: string; error?: string; exit_code?: number }>(
      `/api/v1/scans/${scanId}/infra/tool`,
      { method: "POST", body: JSON.stringify({ tool, profile }) }
    ),
  getSessionContext: (scanId: string) =>
    fetchApi<{ roles: unknown[]; hierarchy_hint?: unknown }>(
      `/api/v1/scans/${scanId}/session-context`
    ),
  listGlobalFindings: (params?: { severity?: string; confirmed_only?: boolean; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.severity) q.set("severity", params.severity);
    if (params?.confirmed_only) q.set("confirmed_only", "true");
    if (params?.limit) q.set("limit", String(params.limit));
    const qs = q.toString();
    return fetchApi<Finding[]>(`/api/v1/findings${qs ? `?${qs}` : ""}`);
  },
  getEndpoints: (scanId: string) =>
    fetchApi<Endpoint[]>(`/api/v1/scans/${scanId}/endpoints`, { timeoutMs: 20_000 }),
  getTransactions: (scanId: string, limit = 500) =>
    fetchApi<HttpTransaction[]>(`/api/v1/scans/${scanId}/transactions?limit=${limit}`, {
      timeoutMs: 20_000,
    }),
  getAINotes: (scanId: string) =>
    fetchApi<AINote[]>(`/api/v1/ai/scans/${scanId}/notes`, { timeoutMs: 15_000 }),
  getBanner: () => fetchApi<{ banner: string }>("/api/v1/auth/banner"),
  getAIHealth: (probe = false) =>
    fetchApi<{
      ok: boolean;
      message?: string;
      model?: string;
      models?: string[];
      model_ready?: boolean;
      model_size_warning?: string;
    }>(`/api/v1/ai/health${probe ? "?probe=true" : ""}`),
  runAIAnalysis: (scanId: string) =>
    fetchApi<AIAnalysisStatus>(`/api/v1/ai/scans/${scanId}/analyze`, {
      method: "POST",
      timeoutMs: 30_000,
    }),
  getAIAnalysisStatus: (scanId: string) =>
    fetchApi<AIAnalysisStatus>(`/api/v1/ai/scans/${scanId}/analyze/status`),
  uploadHar: async (scanId: string, file: File) => {
    const form = new FormData();
    form.append("upload", file);
    const res = await fetch(`${apiBase()}/api/v1/scans/${scanId}/har`, {
      method: "POST",
      body: form,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ detail: res.statusText }));
      throw new Error(formatApiError(err.detail) || `HTTP ${res.status}`);
    }
    return res.json() as Promise<{ imported_endpoints: number; har_entries: number }>;
  },
  downloadReport: (scanId: string, format: "pdf") =>
    downloadBlob(
      `/api/v1/scans/${scanId}/reports/${format}/download`,
      `webaudit-${scanId.slice(0, 8)}.${format}`
    ),
  pauseScan: (id: string) => fetchApi(`/api/v1/scans/${id}/pause`, { method: "POST" }),
  resumeScan: (id: string) => fetchApi(`/api/v1/scans/${id}/resume`, { method: "POST" }),
};

export function wsScanUrl(scanId: string): string {
  return `${API_BASE.replace(/^http/, "ws")}/api/v1/scans/ws/${scanId}`;
}
