export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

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
    const res = await fetch(`${API_BASE}${path}`, {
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
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function downloadBlob(path: string, filename: string): Promise<void> {
  const res = await fetch(`${API_BASE}${path}`);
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
  created_at: string;
}

export interface Scan {
  id: string;
  target_id: string;
  status: string;
  progress_percent: number;
  current_phase: string | null;
  emergency_stopped: boolean;
  phases: Record<string, unknown>;
  config: Record<string, unknown>;
  started_at: string | null;
  completed_at: string | null;
  error_message: string | null;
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
    security: boolean;
    policy: boolean;
    api_checks: boolean;
    extended: boolean;
    active: boolean;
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
}

export const api = {
  getScanOptions: () => fetchApi<ScanOptions>("/api/v1/scans/options"),
  listTargets: () => fetchApi<Target[]>("/api/v1/targets"),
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
  listScans: () => fetchApi<Scan[]>("/api/v1/scans"),
  createScan: (targetId: string, config?: Record<string, unknown>) =>
    fetchApi<Scan>("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify({ target_id: targetId, config: config || {} }),
    }),
  getScan: (id: string) => fetchApi<Scan>(`/api/v1/scans/${id}`),
  stopScan: (id: string) => fetchApi(`/api/v1/scans/${id}/stop`, { method: "POST" }),
  getFindings: (scanId: string) => fetchApi<Finding[]>(`/api/v1/scans/${scanId}/findings`),
  getScanEvents: (scanId: string) => fetchApi<ScanEvent[]>(`/api/v1/scans/${scanId}/events`),
  explainScanEvent: (scanId: string, eventId: string) =>
    fetchApi<{
      explanation: string;
      sources: { source?: string; text?: string; score?: string }[];
      model?: string | null;
    }>(`/api/v1/scans/${scanId}/events/${eventId}/explain`, {
      method: "POST",
      timeoutMs: 120_000,
    }),
  getFindingManualFollowup: (findingId: string) =>
    fetchApi<{
      sections: { title: string; items: string[] }[];
      items: string[];
      summary: string;
    }>(`/api/v1/findings/${findingId}/manual-followup`),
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
  getEndpoints: (scanId: string) => fetchApi<Endpoint[]>(`/api/v1/scans/${scanId}/endpoints`),
  getTransactions: (scanId: string) => fetchApi<HttpTransaction[]>(`/api/v1/scans/${scanId}/transactions`),
  getAINotes: (scanId: string) => fetchApi<AINote[]>(`/api/v1/ai/scans/${scanId}/notes`),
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
    const res = await fetch(`${API_BASE}/api/v1/scans/${scanId}/har`, {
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
  const base = API_BASE.replace(/^http/, "ws");
  return `${base}/api/v1/scans/ws/${scanId}`;
}
