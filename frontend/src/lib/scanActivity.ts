import type { ScanEvent } from "@/lib/api";

export type ActivityVerdict = "secure" | "vulnerable" | "inconclusive" | "info";

export interface VaultPlaybook {
  goal?: string;
  why?: string;
  techniques?: string[];
}

export interface ScanActivityDetail {
  module?: string;
  step?: string;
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
  secrets: "Secrets",
  active: "Active attacks",
  fuzz: "Fuzz / injection",
  fuzz_verify: "Fuzz verify",
  oob: "OOB blind",
  nuclei: "Nuclei",
  idor: "IDOR / BOLA",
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

export function groupEventsByModule(events: ScanEvent[]): Record<string, ScanEvent[]> {
  const out: Record<string, ScanEvent[]> = {};
  for (const ev of events) {
    const m = getEventModule(ev);
    if (!out[m]) out[m] = [];
    out[m].push(ev);
  }
  return out;
}
