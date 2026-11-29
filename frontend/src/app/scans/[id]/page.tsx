"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useParams, useSearchParams } from "next/navigation";
import { ScanDashboard } from "@/components/ScanDashboard";
import { FindingDetailDialog } from "@/components/FindingDetailDialog";
import type { ScanProgressEvent } from "@/components/ScanProgress";
import Link from "next/link";
import { ChevronLeft } from "lucide-react";
import { ScanToolbar } from "@/components/scan/ScanToolbar";
import { ScanManageMenu } from "@/components/scan/ScanManageMenu";
import { ScanExtrasPanel } from "@/components/scan/ScanExtrasPanel";
import { ScanModuleGuide } from "@/components/scan/ScanModuleGuide";
import { ModuleRequirementAlerts } from "@/components/scan/ModuleRequirementAlerts";
import { ScopeBanner } from "@/components/scan/ScopeBanner";
import { ScanComparePanel } from "@/components/scan/ScanComparePanel";
import { ScanCoveragePanel } from "@/components/scan/ScanCoveragePanel";
import { ThreatModelPanel } from "@/components/scan/ThreatModelPanel";
import { SmbHealthPanel } from "@/components/scan/SmbHealthPanel";
import { ScanFindingGroupsPanel } from "@/components/scan/ScanFindingGroupsPanel";
import { ScanReportTemplates } from "@/components/scan/ScanReportTemplates";
import { AttackChainsPanel } from "@/components/scan/AttackChainsPanel";
import { ScanResultHero } from "@/components/scan/ScanResultHero";
import { collectScanConfigAlerts } from "@/lib/moduleRequirements";
import { Alert } from "@/components/ui/Alert";
import { CollapsibleSection } from "@/components/ui/CollapsibleSection";
import { useUiMode } from "@/lib/uiMode";
import {
  api,
  type AIAnalysisStatus,
  type AINote,
  type Endpoint,
  type Finding,
  type HttpTransaction,
  type Scan,
  type ScanEvent,
  type ScanOptions,
  type ReportFileInfo,
  type Target,
} from "@/lib/api";

export default function ScanDetailPage() {
  const params = useParams();
  const searchParams = useSearchParams();
  const { isOwner, isSpecialist } = useUiMode();
  const scanId = params.id as string;
  const initialEventId = searchParams.get("event");
  const initialTab = searchParams.get("tab");
  const highlightTx = searchParams.get("tx");
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [transactions, setTransactions] = useState<HttpTransaction[]>([]);
  const [aiNotes, setAiNotes] = useState<AINote[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [findingDialogOpen, setFindingDialogOpen] = useState(false);
  const [tab, setTab] = useState<"findings" | "endpoints" | "http" | "live" | "ai">("findings");

  useEffect(() => {
    if (initialTab === "http" || initialTab === "findings" || initialTab === "endpoints" || initialTab === "live" || initialTab === "ai") {
      setTab(initialTab);
    }
  }, [initialTab]);

  useEffect(() => {
    if (!highlightTx || tab !== "http") return;
    const el = document.getElementById(`http-tx-${highlightTx}`);
    el?.scrollIntoView({ behavior: "smooth", block: "center" });
  }, [highlightTx, tab, transactions.length]);
  const [scanEvents, setScanEvents] = useState<ScanEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiStatus, setAiStatus] = useState<AIAnalysisStatus | null>(null);
  const aiPollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const [exportLoading, setExportLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [scanOptions, setScanOptions] = useState<ScanOptions | null>(null);
  const [reports, setReports] = useState<ReportFileInfo[]>([]);
  const [target, setTarget] = useState<Target | null>(null);
  const [otherScans, setOtherScans] = useState<{ id: string; label: string }[]>([]);

  const loadInFlight = useRef(false);

  const load = useCallback(async () => {
    if (loadInFlight.current) return;
    loadInFlight.current = true;
    try {
      const results = await Promise.allSettled([
        api.getScan(scanId),
        api.getFindings(scanId),
        api.getEndpoints(scanId),
        api.getTransactions(scanId),
        api.getAINotes(scanId),
        api.getScanEvents(scanId),
        api.listScanReports(scanId),
      ]);

      if (results[0].status === "fulfilled") {
        setScan(results[0].value);
        setScanError(null);
        void api.getTarget(results[0].value.target_id).then(setTarget).catch(() => setTarget(null));
      } else {
        setScanError(
          results[0].reason instanceof Error ? results[0].reason.message : "Not found"
        );
      }
      if (results[1].status === "fulfilled") setFindings(results[1].value);
      if (results[2].status === "fulfilled") setEndpoints(results[2].value);
      if (results[3].status === "fulfilled") setTransactions(results[3].value);
      if (results[4].status === "fulfilled") setAiNotes(results[4].value);
      if (results[5].status === "fulfilled") setScanEvents(results[5].value);
      if (results[6].status === "fulfilled") setReports(results[6].value);
    } finally {
      loadInFlight.current = false;
      setLoading(false);
    }
  }, [scanId]);

  const pollMs = scan?.status === "running" || scan?.status === "pending" ? 2500 : 5000;

  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), pollMs);
    return () => clearInterval(t);
  }, [load, pollMs]);

  useEffect(() => {
    api.getScanOptions().then(setScanOptions).catch(() => setScanOptions(null));
    api
      .listScans()
      .then((scans) =>
        setOtherScans(
          scans
            .filter((s) => s.id !== scanId && s.status === "completed")
            .slice(0, 20)
            .map((s) => ({ id: s.id, label: `${s.id.slice(0, 8)}… (${s.status})` }))
        )
      )
      .catch(() => setOtherScans([]));
  }, [scanId]);

  useEffect(() => {
    return () => {
      if (aiPollRef.current) clearInterval(aiPollRef.current);
    };
  }, []);

  const handleProgress = useCallback((data: ScanProgressEvent) => {
    setScan((prev) =>
      prev
        ? {
            ...prev,
            status: (data.status as Scan["status"]) ?? prev.status,
            progress_percent: data.progress ?? prev.progress_percent,
            current_phase: data.phase ?? prev.current_phase,
            phases: data.phases ?? prev.phases,
          }
        : prev
    );
  }, []);

  const lastDetailLoad = useRef(0);
  const onProgressWithRefresh = useCallback(
    (data: ScanProgressEvent) => {
      handleProgress(data);
      const now = Date.now();
      if (now - lastDetailLoad.current > 1500) {
        lastDetailLoad.current = now;
        void (async () => {
          const results = await Promise.allSettled([
            api.getEndpoints(scanId),
            api.getTransactions(scanId),
            api.getFindings(scanId),
            api.getScanEvents(scanId),
          ]);
          if (results[0].status === "fulfilled") setEndpoints(results[0].value);
          if (results[1].status === "fulfilled") setTransactions(results[1].value);
          if (results[2].status === "fulfilled") setFindings(results[2].value);
          if (results[3].status === "fulfilled") setScanEvents(results[3].value);
        })();
      }
    },
    [handleProgress, scanId]
  );

  const openFinding = (f: Finding) => {
    setSelectedFinding(f);
    setFindingDialogOpen(true);
  };

  const emergencyStop = async () => {
    await api.stopScan(scanId);
    load();
  };

  const runAI = async () => {
    setActionError(null);
    setActionMessage(null);
    setAiLoading(true);
    setTab("ai");
    if (aiPollRef.current) clearInterval(aiPollRef.current);

    try {
      const health = await api.getAIHealth(false);
      if (!health.ok) {
        setActionError(
          health.message ??
            "AI provider is not ready. Check Ollama is running and OLLAMA_MODEL is pulled."
        );
        setAiLoading(false);
        return;
      }
      if (health.model_size_warning) {
        setActionMessage(health.model_size_warning);
      }

      const started = await api.runAIAnalysis(scanId);
      setAiStatus(started);
      setActionMessage(
        started.message ??
          "AI analysis started — results appear below as each step finishes."
      );

      const poll = async () => {
        try {
          const [status, notes] = await Promise.all([
            api.getAIAnalysisStatus(scanId),
            api.getAINotes(scanId),
          ]);
          setAiStatus(status);
          setAiNotes(notes);
          if (status.status === "completed") {
            if (aiPollRef.current) clearInterval(aiPollRef.current);
            aiPollRef.current = null;
            setAiLoading(false);
            setActionMessage(status.detail ?? "AI analysis complete.");
            await load();
          } else if (status.status === "error") {
            if (aiPollRef.current) clearInterval(aiPollRef.current);
            aiPollRef.current = null;
            setAiLoading(false);
            setActionError(status.error ?? "AI analysis failed");
          }
        } catch {
          /* keep polling */
        }
      };

      await poll();
      aiPollRef.current = setInterval(poll, 2000);
    } catch (e) {
      const msg = e instanceof Error ? e.message : "AI analysis failed";
      if (msg.includes("abort")) {
        setActionError(
          "Request timed out while starting AI. Check backend logs — analysis may still be running; refresh in a minute."
        );
      } else {
        setActionError(msg);
      }
      setAiLoading(false);
    }
  };

  const exportPdf = async () => {
    setActionError(null);
    setActionMessage(null);
    setExportLoading(true);
    try {
      await api.downloadReport(scanId, "pdf");
      setActionMessage("PDF report downloaded.");
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "PDF export failed");
    } finally {
      setExportLoading(false);
    }
  };

  const pauseScan = async () => {
    try {
      await api.pauseScan(scanId);
      setActionMessage("Scan paused.");
      await load();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Pause failed");
    }
  };

  const resumeScan = async () => {
    try {
      await api.resumeScan(scanId);
      setActionMessage("Scan resumed.");
      await load();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : "Resume failed");
    }
  };

  const confirmedCount = useMemo(
    () =>
      findings.filter(
        (f) =>
          Boolean(f.evidence?.confirmed) ||
          f.triage_status === "confirmed" ||
          (typeof f.title === "string" && f.title.includes("[Verified]"))
      ).length,
    [findings]
  );

  const visibleFindings = useMemo(() => {
    if (!isOwner) return findings;
    return findings.filter((f) => {
      if (f.category === "false-positive" || f.false_positive || f.triage_status === "false_positive") {
        return false;
      }
      if ((f.title || "").startsWith("Fuzz anomaly")) return false;
      return (
        Boolean(f.evidence?.confirmed) ||
        f.triage_status === "confirmed" ||
        (f.title || "").includes("[Verified]") ||
        ["critical", "high"].includes(String(f.severity))
      );
    });
  }, [findings, isOwner]);

  if (loading) {
    return (
      <div className="space-y-3 animate-fade-in">
        <p className="text-muted-foreground">Загрузка скана…</p>
        <p className="text-xs text-muted-foreground">
          Если это дольше 20 сек — API перегружен. Обновите страницу или перезапустите uvicorn.
        </p>
      </div>
    );
  }

  if (!scan && scanError) {
    return (
      <div className="space-y-4 animate-fade-in">
        <Alert variant="error">{scanError}</Alert>
        <Link href="/scans" className="text-sm text-primary hover:underline">
          ← К списку сканов
        </Link>
      </div>
    );
  }

  return (
    <div className="animate-fade-in space-y-4">
      <Link
        href={isOwner ? "/smb" : "/scans"}
        className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-primary"
      >
        <ChevronLeft className="h-4 w-4" /> {isOwner ? "К «Для бизнеса»" : "К списку сканов"}
      </Link>
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            {isOwner ? "Результат проверки" : "Скан"}{" "}
            <span className="font-mono text-lg text-muted-foreground">{scanId.slice(0, 8)}…</span>
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {isOwner
              ? "Сверху — итог и шаги. Ниже — подтверждённые находки."
              : "Итог сверху. Журнал, HTTP и AI — во вкладках."}
          </p>
        </div>
        <div className="flex flex-col gap-3 items-stretch sm:items-end">
          <ScanToolbar
            scan={scan}
            aiReachable={scanOptions?.ai?.reachable ?? true}
            aiHint={scanOptions?.ai?.hint_ru}
            aiLoading={aiLoading}
            exportLoading={exportLoading}
            onPause={pauseScan}
            onResume={resumeScan}
            onStop={emergencyStop}
            onAI={runAI}
            onExportPdf={exportPdf}
          />
          {scan && isSpecialist ? (
            <ScanManageMenu scan={scan} reports={reports} onUpdated={load} />
          ) : null}
        </div>
      </div>

      <ScanResultHero
        scanId={scanId}
        scan={scan}
        findingsCount={findings.length}
        confirmedCount={confirmedCount}
        onExportPdf={exportPdf}
        exportLoading={exportLoading}
        isOwner={isOwner}
      />

      {isSpecialist ? <ScopeBanner target={target} /> : null}

      {isSpecialist ? (
        <CollapsibleSection
          title="Дополнительно"
          description="Coverage, сравнение, группы, Red extras"
          badge="optional"
        >
          <div className="space-y-4">
            <ScanModuleGuide scanId={scanId} />
            <AttackChainsPanel
              scanId={scanId}
              onSelectFinding={(fid) => {
                const f = findings.find((x) => x.id === fid);
                if (f) openFinding(f);
              }}
            />
            <ScanFindingGroupsPanel scanId={scanId} />
            <div className="grid gap-4 md:grid-cols-2">
              <SmbHealthPanel scanId={scanId} targetId={scan?.target_id} />
              <ScanComparePanel scanId={scanId} targetId={scan?.target_id} otherScans={otherScans} />
              <ScanReportTemplates scanId={scanId} />
              <ScanCoveragePanel scanId={scanId} />
              <ThreatModelPanel />
            </div>
            <ScanExtrasPanel scanId={scanId} scanOptions={scanOptions} onUpdated={load} />
          </div>
        </CollapsibleSection>
      ) : (
        <CollapsibleSection
          title="Что проверяли и детали"
          description="Модули скана, покрытие, сравнение прогонов"
          badge="optional"
        >
          <div className="space-y-4">
            <ScanModuleGuide scanId={scanId} />
            <div className="grid gap-4 md:grid-cols-2">
              <ScanCoveragePanel scanId={scanId} />
              <ScanComparePanel scanId={scanId} targetId={scan?.target_id} otherScans={otherScans} />
            </div>
          </div>
        </CollapsibleSection>
      )}

      {scan && scanOptions && isSpecialist ? (
        <ModuleRequirementAlerts
          alerts={collectScanConfigAlerts(scan.config ?? {}, scanOptions)}
        />
      ) : null}

      {scan?.status === "running" && scan.current_phase === "credential_brute" && (
        <Alert variant="info">
          Идёт проверка слабых паролей — это может занять время. Смотрите вкладку «Журнал».
        </Alert>
      )}

      {actionMessage && (
        <Alert variant="success">{actionMessage}</Alert>
      )}
      {actionError && (
        <Alert variant="error">{actionError}</Alert>
      )}

      <div id="scan-main">
        {isOwner && visibleFindings.length < findings.length ? (
          <p className="text-xs text-muted-foreground mb-2">
            Показаны подтверждённые / важные находки ({visibleFindings.length} из {findings.length}).
            Переключитесь в режим «Специалист», чтобы видеть весь шум и Live.
          </p>
        ) : null}
        <ScanDashboard
          scanId={scanId}
          scan={scan}
          scanError={scanError}
          findings={visibleFindings}
          endpoints={endpoints}
          transactions={transactions}
          aiNotes={aiNotes}
          aiStatus={aiStatus}
          aiLoading={aiLoading}
          tab={tab}
          onTabChange={setTab}
          onSelectFinding={openFinding}
          onScanUpdate={load}
          onProgress={onProgressWithRefresh}
          scanEvents={scanEvents}
          initialEventId={initialEventId}
          highlightTransactionId={highlightTx}
          scanOptions={scanOptions}
        />
      </div>

      <FindingDetailDialog
        finding={selectedFinding}
        open={findingDialogOpen}
        onOpenChange={setFindingDialogOpen}
        onFindingUpdated={(f) => {
          setFindings((prev) => prev.map((x) => (x.id === f.id ? f : x)));
          setSelectedFinding(f);
        }}
      />
    </div>
  );
}
