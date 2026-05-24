"use client";

import { useState } from "react";
import type {
  AIAnalysisStatus,
  AINote,
  Endpoint,
  Finding,
  HttpTransaction,
  Scan,
  ScanEvent,
} from "@/lib/api";
import { SeverityChart } from "@/components/SeverityChart";
import { FindingsTable } from "@/components/FindingsTable";
import { ScanActivityPanel } from "@/components/scan/ScanActivityPanel";
import { MethodologyChecklist } from "@/components/scan/MethodologyChecklist";
import type { ScanOptions } from "@/lib/api";
import { ScanProgress, type ScanProgressEvent } from "@/components/ScanProgress";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Alert } from "@/components/ui/Alert";
import {
  Activity,
  Brain,
  Globe,
  Radio,
  ShieldAlert,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { SCAN_TAB_HINTS } from "@/lib/uiHints";

const PHASES = [
  "recon",
  "waf",
  "crawl",
  "dir_discovery",
  "security",
  "active",
  "secrets",
  "fuzz",
  "verify",
  "browser",
] as const;

interface Props {
  scanId: string;
  scan: Scan | null;
  scanError: string | null;
  findings: Finding[];
  endpoints: Endpoint[];
  transactions: HttpTransaction[];
  aiNotes: AINote[];
  aiStatus?: AIAnalysisStatus | null;
  aiLoading?: boolean;
  tab: "findings" | "endpoints" | "http" | "live" | "ai";
  onTabChange: (t: Props["tab"]) => void;
  scanEvents?: ScanEvent[];
  onSelectFinding: (f: Finding) => void;
  onScanUpdate: () => void;
  onProgress?: (data: ScanProgressEvent) => void;
  /** Deep-link: open activity detail for this event id. */
  initialEventId?: string | null;
  scanOptions?: ScanOptions | null;
}

const PHASE_TO_MODULE: Record<string, string> = {
  recon: "recon",
  waf: "waf_detect",
  crawl: "crawl",
  dir_discovery: "dir_discovery",
  security: "security",
  active: "active",
  secrets: "secrets",
  fuzz: "fuzz",
  verify: "fuzz_verify",
  browser: "browser",
};

export function ScanDashboard({
  scanId,
  scan,
  scanError,
  findings,
  endpoints,
  transactions,
  aiNotes,
  aiStatus,
  aiLoading,
  tab,
  onTabChange,
  onSelectFinding,
  onScanUpdate,
  onProgress,
  scanEvents = [],
  initialEventId = null,
  scanOptions = null,
}: Props) {
  const [activityModule, setActivityModule] = useState<string | null>(null);
  const status = scan?.status ?? "unknown";
  const phase = scan?.current_phase ?? "—";
  const progress = scan?.progress_percent ?? 0;
  const scanFinished = status === "completed" || status === "stopped";

  const severityCounts = findings.reduce<Record<string, number>>((acc, f) => {
    acc[f.severity] = (acc[f.severity] || 0) + 1;
    return acc;
  }, {});

  const running = status === "running" || status === "pending";

  return (
    <div className="space-y-4">
      {scanError && (
        <Alert variant="warning">
          Scan metadata unavailable ({scanError}). Live results below may still update.
        </Alert>
      )}

      {scan?.error_message && (
        <Alert variant="error">
          <strong>Scan error:</strong> {scan.error_message}
        </Alert>
      )}

      <div className="rounded-md border border-border/60 bg-muted/15 px-3 py-2 text-xs space-y-2">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 tabular-nums">
          <OverviewStat label="Status" value={status} />
          <OverviewStat label="Phase" value={(phase ?? "—").replace(/_/g, " ")} />
          <OverviewStat label="Progress" value={`${progress.toFixed(0)}%`} />
          <OverviewStat label="Findings" value={String(findings.length)} />
          <OverviewStat label="Endpoints" value={String(endpoints.length)} />
          <OverviewStat label="HTTP" value={String(transactions.length)} />
          {(severityCounts.critical || 0) > 0 && (
            <OverviewStat label="Critical" value={String(severityCounts.critical)} warn="critical" />
          )}
          {(severityCounts.high || 0) > 0 && (
            <OverviewStat label="High" value={String(severityCounts.high)} warn="high" />
          )}
        </div>

        {running && scan && (
          <ScanProgress scan={scan} onUpdate={onProgress} compact />
        )}

        <div className="flex flex-wrap gap-1">
          {PHASES.map((p) => {
            const ph = scan?.phases?.[p] as { status?: string; percent?: number } | undefined;
            const active = running && phase === p;
            const done = scanFinished || ph?.status === "completed";
            const mod = PHASE_TO_MODULE[p] ?? p;
            const modActive = activityModule === mod && tab === "live";
            return (
              <button
                key={p}
                type="button"
                title="Открыть журнал в Live"
                onClick={() => {
                  setActivityModule(mod);
                  onTabChange("live");
                }}
                className={cn(
                  "rounded px-2 py-0.5 font-mono text-[10px] capitalize border transition-colors",
                  active && "border-primary bg-primary/15 text-primary",
                  done && !active && "border-green-500/40 text-green-600/90",
                  !done && !active && "border-border/60 text-muted-foreground",
                  modActive && "ring-1 ring-primary",
                  "hover:border-primary/50 cursor-pointer"
                )}
              >
                {p.replace(/_/g, " ")}
              </button>
            );
          })}
        </div>
      </div>

      {running && transactions.length > 0 && (
        <div className="rounded-md border border-border/50 px-3 py-2">
          <p className="text-xs text-muted-foreground mb-1">Последние запросы</p>
          <HttpActivity transactions={transactions.slice(0, 6)} />
        </div>
      )}

      {scanOptions?.methodology_checklist?.sections?.length ? (
        <MethodologyChecklist
          sections={scanOptions.methodology_checklist.sections}
          phase={phase}
        />
      ) : null}

      <Card>
        <CardContent className="pt-6">
            <Tabs value={tab} onValueChange={(v) => onTabChange(v as Props["tab"])}>
              <p className="text-xs text-muted-foreground mb-2">
                {SCAN_TAB_HINTS[tab] ?? "Детали скана"}
              </p>
              <TabsList className="w-full grid grid-cols-5 mb-4">
                <TabsTrigger value="findings" className="gap-1 text-xs sm:text-sm">
                  <ShieldAlert className="h-3.5 w-3.5 hidden sm:block" />
                  Findings {findings.length > 0 && `(${findings.length})`}
                </TabsTrigger>
                <TabsTrigger value="live" className="gap-1 text-xs sm:text-sm">
                  <Radio className="h-3.5 w-3.5 hidden sm:block" />
                  Live
                </TabsTrigger>
                <TabsTrigger value="http" className="gap-1 text-xs sm:text-sm">
                  <Activity className="h-3.5 w-3.5 hidden sm:block" />
                  HTTP
                </TabsTrigger>
                <TabsTrigger value="endpoints" className="gap-1 text-xs sm:text-sm">
                  <Globe className="h-3.5 w-3.5 hidden sm:block" />
                  URLs
                </TabsTrigger>
                <TabsTrigger value="ai" className="gap-1 text-xs sm:text-sm">
                  <Brain className="h-3.5 w-3.5 hidden sm:block" />
                  AI
                </TabsTrigger>
              </TabsList>
              <TabsContent value="findings" className="space-y-6">
                <div className="rounded-lg border border-border/60 p-4 bg-muted/10">
                  <p className="text-sm font-medium mb-3">Severity</p>
                  <div className="max-w-md">
                    <SeverityChart findings={findings} />
                  </div>
                </div>
                <FindingsTable findings={findings} onSelect={onSelectFinding} />
              </TabsContent>
              <TabsContent value="endpoints">
                <EndpointList endpoints={endpoints} />
              </TabsContent>
              <TabsContent value="http">
                <HttpActivity transactions={transactions} />
              </TabsContent>
              <TabsContent value="live" className="min-h-[min(75vh,920px)]">
                <ScanActivityPanel
                  events={scanEvents}
                  initialModule={activityModule}
                  initialEventId={initialEventId}
                  playbooks={scanOptions?.playbooks}
                />
              </TabsContent>
              <TabsContent value="ai">
                <AINotesPanel notes={aiNotes} status={aiStatus} loading={aiLoading} />
              </TabsContent>
            </Tabs>
        </CardContent>
      </Card>
    </div>
  );
}

function OverviewStat({
  label,
  value,
  warn,
}: {
  label: string;
  value: string;
  warn?: "critical" | "high";
}) {
  return (
    <span className="inline-flex items-baseline gap-1 capitalize">
      <span className="text-muted-foreground">{label}:</span>
      <span
        className={cn(
          "font-medium",
          warn === "critical" && "text-red-400",
          warn === "high" && "text-orange-400"
        )}
      >
        {value}
      </span>
    </span>
  );
}

function EndpointList({ endpoints }: { endpoints: Endpoint[] }) {
  if (endpoints.length === 0) {
    return <p className="text-sm text-muted-foreground">No endpoints discovered yet…</p>;
  }
  return (
    <ul className="space-y-1 text-sm max-h-96 overflow-y-auto font-mono">
      {endpoints.map((e) => (
        <li key={e.id} className="p-2 border-b border-border/50">
          <span className="text-primary">{e.method}</span> {e.url}
          {e.tags?.length > 0 && (
            <span className="block text-xs text-muted-foreground mt-0.5">
              {e.tags.join(", ")}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

function HttpActivity({ transactions }: { transactions: HttpTransaction[] }) {
  if (transactions.length === 0) {
    return <p className="text-sm text-muted-foreground">No HTTP traffic logged yet…</p>;
  }
  return (
    <ul className="space-y-1 text-xs max-h-96 overflow-y-auto font-mono">
      {transactions.slice(0, 100).map((tx) => (
        <li key={tx.id} className="p-2 border-b border-border/50">
          <span
            className={
              tx.response_status && tx.response_status < 400
                ? "text-green-400"
                : "text-yellow-400"
            }
          >
            {tx.response_status ?? "?"}
          </span>{" "}
          <span className="text-primary">{tx.request_method}</span>{" "}
          <span className="break-all">{tx.request_url}</span>
          {tx.payload_used && <span className="text-red-400 ml-1">[fuzz]</span>}
          {tx.timing_ms != null && (
            <span className="text-muted-foreground ml-1">{tx.timing_ms.toFixed(0)}ms</span>
          )}
        </li>
      ))}
    </ul>
  );
}

function AINotesPanel({
  notes,
  status,
  loading,
}: {
  notes: AINote[];
  status?: AIAnalysisStatus | null;
  loading?: boolean;
}) {
  const isRunning = loading || status?.status === "running" || status?.status === "started";
  const filtered = notes.filter((n) => !n.content.includes("[AI disabled]"));

  return (
    <div className="space-y-4">
      {isRunning && (
        <div className="rounded-lg border border-primary/40 bg-primary/5 p-4">
          <p className="text-sm font-medium text-primary">AI analysis in progress</p>
          {status?.detail && (
            <p className="text-sm text-muted-foreground mt-1">{status.detail}</p>
          )}
          <div className="mt-3 h-2 bg-muted rounded-full overflow-hidden">
            <div
              className="h-full bg-primary transition-all duration-500"
              style={{ width: `${status?.progress ?? 5}%` }}
            />
          </div>
          <p className="text-xs text-muted-foreground mt-2">
            {status?.provider && status?.model
              ? `${status.provider} · ${status.model}`
              : "Ollama"}
            {status?.findings_total
              ? ` — findings ${status.findings_done ?? 0}/${status.findings_total}`
              : ""}
            {status?.step ? ` — step: ${status.step}` : ""}
          </p>
        </div>
      )}

      {filtered.length === 0 && !isRunning && (
        <p className="text-sm text-muted-foreground">
          No AI notes yet. Run AI Analysis (30B model may take several minutes per finding).
        </p>
      )}

      <div className="space-y-3 max-h-[28rem] overflow-y-auto">
        {filtered.map((n) => (
          <div key={n.id} className="p-3 bg-muted/50 rounded-lg border border-border/50">
            <p className="text-xs text-primary uppercase font-medium">{n.agent_type}</p>
            <pre className="text-xs whitespace-pre-wrap mt-2 leading-relaxed">{n.content}</pre>
          </div>
        ))}
      </div>
    </div>
  );
}
