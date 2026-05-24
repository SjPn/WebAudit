"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useParams, useSearchParams } from "next/navigation";
import { ScanDashboard } from "@/components/ScanDashboard";
import { FindingDetailDialog } from "@/components/FindingDetailDialog";
import type { ScanProgressEvent } from "@/components/ScanProgress";
import Link from "next/link";
import { ChevronLeft } from "lucide-react";
import { ScanToolbar } from "@/components/scan/ScanToolbar";
import { ScanExtrasPanel } from "@/components/scan/ScanExtrasPanel";
import { PageHeader } from "@/components/ui/PageHeader";
import { Alert } from "@/components/ui/Alert";
import { StatusBadge } from "@/components/StatusBadge";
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
} from "@/lib/api";

export default function ScanDetailPage() {
  const params = useParams();
  const searchParams = useSearchParams();
  const scanId = params.id as string;
  const initialEventId = searchParams.get("event");
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [endpoints, setEndpoints] = useState<Endpoint[]>([]);
  const [transactions, setTransactions] = useState<HttpTransaction[]>([]);
  const [aiNotes, setAiNotes] = useState<AINote[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [findingDialogOpen, setFindingDialogOpen] = useState(false);
  const [tab, setTab] = useState<"findings" | "endpoints" | "http" | "live" | "ai">("findings");
  const [scanEvents, setScanEvents] = useState<ScanEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiStatus, setAiStatus] = useState<AIAnalysisStatus | null>(null);
  const aiPollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const [exportLoading, setExportLoading] = useState(false);
  const [actionMessage, setActionMessage] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [scanOptions, setScanOptions] = useState<ScanOptions | null>(null);

  const load = useCallback(async () => {
    const results = await Promise.allSettled([
      api.getScan(scanId),
      api.getFindings(scanId),
      api.getEndpoints(scanId),
      api.getTransactions(scanId),
      api.getAINotes(scanId),
      api.getScanEvents(scanId),
    ]);

    if (results[0].status === "fulfilled") {
      setScan(results[0].value);
      setScanError(null);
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
    setLoading(false);
  }, [scanId]);

  const pollMs = scan?.status === "running" || scan?.status === "pending" ? 1000 : 3000;

  useEffect(() => {
    load();
    const t = setInterval(load, pollMs);
    return () => clearInterval(t);
  }, [load, pollMs]);

  useEffect(() => {
    api.getScanOptions().then(setScanOptions).catch(() => setScanOptions(null));
  }, []);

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

  if (loading) {
    return <p className="text-muted-foreground">Loading scan data…</p>;
  }

  return (
    <div className="animate-fade-in">
      <Link
        href="/"
        className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-primary mb-4"
      >
        <ChevronLeft className="h-4 w-4" /> Back
      </Link>
      <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4 mb-4">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2">
            Scan {scanId.slice(0, 8)}…
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            Журнал шагов — вкладка Live. PDF отчёт включает все события скана.
          </p>
          <p className="text-xs text-muted-foreground font-mono">{scanId}</p>
          {scan && (
            <div className="mt-2">
              <StatusBadge status={scan.status} />
            </div>
          )}
        </div>
        <ScanToolbar
          scan={scan}
          aiLoading={aiLoading}
          exportLoading={exportLoading}
          onPause={pauseScan}
          onResume={resumeScan}
          onStop={emergencyStop}
          onAI={runAI}
          onExportPdf={exportPdf}
        />
      </div>

      <ScanExtrasPanel scanId={scanId} onUpdated={load} />

      {actionMessage && (
        <Alert variant="success" className="mb-4">
          {actionMessage}
        </Alert>
      )}
      {actionError && (
        <Alert variant="error" className="mb-4">
          {actionError}
        </Alert>
      )}

      <ScanDashboard
        scanId={scanId}
        scan={scan}
        scanError={scanError}
        findings={findings}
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
        scanOptions={scanOptions}
      />

      <FindingDetailDialog
        finding={selectedFinding}
        open={findingDialogOpen}
        onOpenChange={setFindingDialogOpen}
      />
    </div>
  );
}
