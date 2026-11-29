import type { ScanEvent } from "@/lib/api";

export type ActivityVerdict = "secure" | "vulnerable" | "inconclusive" | "info";

export interface VaultPlaybook {
  goal?: string;
  why?: string;
  techniques?: string[];
}

export type ModuleResult = Record<string, unknown> & {
  kind?: string;
};

export type ResultRole = "summary" | "progress" | "probe" | "finding";

export interface ScanActivityDetail {
  module?: string;
  step?: string;
  phase_status?: string;
  result_role?: ResultRole;
  vault_playbook?: VaultPlaybook;
  ai_explanation?: string;
  ai_explanation_sources?: { source?: string; text?: string; score?: string }[];
  command?: string;
  http_method?: string;
  url?: string;
  verdict?: ActivityVerdict;
  reasoning?: string;
  steps?: string[];
  request_summary?: string;
  response_summary?: string;
  output?: string;
  tool?: string;
  exit_code?: number;
  reproduction?: string[];
  result?: Record<string, unknown>;
  phase?: string;
  [key: string]: unknown;
}

export const MODULE_LABELS: Record<string, string> = {
  recon: "Reconnaissance",
  waf_detect: "WAF / CDN",
  crawl: "Crawl",
  dir_discovery: "Directory discovery",
  security: "Security & policy",
  cache_audit: "Cache audit",
  secrets: "Secrets",
  active: "Active attacks",
  credential_brute: "Login brute-force",
  infra: "Infra / Kali sandbox",
  fuzz: "Fuzz / injection",
  fuzz_verify: "Fuzz verify",
  oob: "OOB blind",
  nuclei: "Nuclei",
  idor: "IDOR / BOLA",
  authz: "AuthZ playbooks",
  authz_vertical: "Vertical AuthZ",
  coverage: "Coverage gaps",
  stored_xss: "Stored XSS",
  login_hardening: "Login hardening",
  browser: "Browser DAST",
};

export const VERDICT_LABELS: Record<ActivityVerdict, string> = {
  secure: "Защищено",
  vulnerable: "Проблема",
  inconclusive: "Неясно",
  info: "Информация",
};

export const VERDICT_STYLES: Record<ActivityVerdict, string> = {
  secure: "bg-green-500/15 text-green-400 border-green-500/40",
  vulnerable: "bg-red-500/15 text-red-400 border-red-500/40",
  inconclusive: "bg-amber-500/15 text-amber-400 border-amber-500/40",
  info: "bg-slate-500/15 text-slate-300 border-slate-500/40",
};

export function getActivityDetail(ev: ScanEvent): ScanActivityDetail {
  return (ev.detail || {}) as ScanActivityDetail;
}

export function getEventModule(ev: ScanEvent): string {
  const d = getActivityDetail(ev);
  if (d.module && typeof d.module === "string") return d.module;
  if (d.phase && typeof d.phase === "string") return d.phase;
  const t = ev.event_type;
  if (t === "waf") return "waf_detect";
  if (t === "recon") return "recon";
  if (t === "infra") return "infra";
  if (t === "credential_brute") return "credential_brute";
  if (t === "dir_probe" || t === "path_hit") return "dir_discovery";
  if (t === "secrets_probe") return "secrets";
  if (t === "security_check") return "security";
  if (t === "finding") return "security";
  return t;
}

export function moduleLabel(moduleId: string): string {
  return MODULE_LABELS[moduleId] ?? moduleId.replace(/_/g, " ");
}

export function verdictOf(ev: ScanEvent): ActivityVerdict {
  const v = getActivityDetail(ev).verdict;
  if (v === "secure" || v === "vulnerable" || v === "inconclusive" || v === "info") {
    return v;
  }
  if (ev.level === "warning" || ev.level === "error") return "vulnerable";
  return "info";
}

/** Verdict for badge styling — WAF phase never uses green «Защищено». */
export function verdictForDisplay(ev: ScanEvent, allEvents?: ScanEvent[]): ActivityVerdict {
  const mod = getEventModule(ev);
  const v = verdictOf(ev);
  if (mod === "waf_detect") {
    return "info";
  }
  return v;
}

/** Context-aware badge text (e.g. WAF: «не обнаружен», not «Защищено»). */
export function verdictLabelText(ev: ScanEvent, allEvents?: ScanEvent[]): string {
  const mod = getEventModule(ev);
  if (mod === "waf_detect") {
    const resolved = resolveModuleResult(ev, allEvents?.length ? allEvents : [ev]);
    if (resolved?.result.waf_detected === true) return "WAF/CDN обнаружен";
    if (resolved?.result.waf_detected === false) return "WAF/CDN не обнаружен";
    const v = verdictOf(ev);
    if (v === "secure") return "WAF/CDN не обнаружен";
    if (v === "vulnerable") return "WAF/CDN обнаружен";
  }
  return VERDICT_LABELS[verdictOf(ev)];
}

function hasModuleResult(d: ScanActivityDetail): boolean {
  const r = d.result;
  return !!r && typeof r === "object" && Object.keys(r).length > 0;
}

function inferResultRole(d: ScanActivityDetail): ResultRole {
  const explicit = d.result_role;
  if (
    explicit === "summary" ||
    explicit === "progress" ||
    explicit === "probe" ||
    explicit === "finding"
  ) {
    return explicit;
  }
  if (d.phase_status === "completed") return "summary";
  const r = d.result as ModuleResult | undefined;
  if (!r || typeof r !== "object") return "summary";
  if (r.findings_count !== undefined || r.subdomains_count !== undefined) return "summary";
  if (r.endpoints_tested !== undefined || r.anomalies_found !== undefined) return "summary";
  if (r.current_payload || r.payload_index !== undefined) return "progress";
  if (r.threat_type || r.param_index !== undefined || r.endpoints_planned !== undefined)
    return "progress";
  if (r.parameter && (r.payloads_planned || r.endpoint_index)) return "progress";
  if (r.path || r.header || r.missing_flags || r.tool) return "probe";
  if (r.category && r.severity) return "finding";
  return "summary";
}

function isSummaryResult(d: ScanActivityDetail): boolean {
  return inferResultRole(d) === "summary";
}

/** Structured result block for Live detail (summary, progress, or probe). */
export function resolveModuleResult(
  event: ScanEvent,
  allEvents: ScanEvent[]
): { result: ModuleResult; fromSibling: boolean; role: ResultRole } | null {
  const d = getActivityDetail(event);
  if (hasModuleResult(d)) {
    const role = inferResultRole(d);
    if (role === "progress" || role === "probe" || role === "finding") {
      return { result: d.result as ModuleResult, fromSibling: false, role };
    }
    return { result: d.result as ModuleResult, fromSibling: false, role: "summary" };
  }
  const mod = getEventModule(event);
  const candidates = allEvents
    .filter((e) => {
      if (getEventModule(e) !== mod) return false;
      const ed = getActivityDetail(e);
      return hasModuleResult(ed) && isSummaryResult(ed);
    })
    .sort((a, b) => {
      const ta = a.created_at ? new Date(a.created_at).getTime() : 0;
      const tb = b.created_at ? new Date(b.created_at).getTime() : 0;
      return tb - ta;
    });
  if (candidates.length) {
    const pick = candidates[0];
    return {
      result: getActivityDetail(pick).result as ModuleResult,
      fromSibling: pick.id !== event.id,
      role: "summary",
    };
  }

  if (mod === "recon") {
    const hosts = allEvents
      .filter((e) => e.event_type === "recon" && getActivityDetail(e).url)
      .map((e) => String(getActivityDetail(e).url));
    if (hosts.length) {
      return {
        result: {
          kind: "recon",
          subdomains_count: 0,
          subdomains: [],
          discovered_hosts: hosts,
          technology: [],
          findings_count: hosts.length,
          legacy_aggregate: true,
        },
        fromSibling: true,
        role: "summary",
      };
    }
  }

  const findingEvents = allEvents.filter(
    (e) =>
      getEventModule(e) === mod &&
      (e.event_type === "finding" || e.level === "warning" || e.level === "error")
  );
  if (findingEvents.length && !candidates.length) {
    return {
      result: {
        kind: mod,
        findings_count: findingEvents.length,
        confirmed_count: 0,
        sample_titles: findingEvents.slice(0, 12).map((e) => e.message),
        legacy_aggregate: true,
        note_ru: "Сводка собрана из отдельных событий находок (старый скан без блока «завершён»).",
      },
      fromSibling: true,
      role: "summary",
    };
  }

  return null;
}

export { inferResultRole };

export function groupEventsByModule(events: ScanEvent[]): Record<string, ScanEvent[]> {
  const out: Record<string, ScanEvent[]> = {};
  for (const ev of events) {
    const m = getEventModule(ev);
    if (!out[m]) out[m] = [];
    out[m].push(ev);
  }
  return out;
}
