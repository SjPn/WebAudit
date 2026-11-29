"use client";

import { useState } from "react";
import { api } from "@/lib/api";
import { TriageBadge } from "@/components/findings/TriageBadge";
import { CheckCircle2, CircleDashed } from "lucide-react";

interface Props {
  scanId: string;
  targetId?: string;
  otherScans: { id: string; label: string }[];
}

export function ScanComparePanel({ scanId, targetId, otherScans }: Props) {
  const [baseline, setBaseline] = useState(otherScans[0]?.id || "");
  const [result, setResult] = useState<Awaited<ReturnType<typeof api.compareScans>> | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retestBusy, setRetestBusy] = useState(false);

  async function runRetest() {
    if (!targetId || !baseline) return;
    setRetestBusy(true);
    setError(null);
    try {
      const scan = await api.createRetestScan(targetId, baseline);
      window.location.href = `/scans/${scan.id}`;
    } catch (e) {
      setError(e instanceof Error ? e.message : "Retest failed");
    } finally {
      setRetestBusy(false);
    }
  }

  async function runCompare() {
    if (!baseline) return;
    setLoading(true);
    setError(null);
    try {
      const data = await api.compareScans(scanId, baseline);
      setResult(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Compare failed");
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  if (otherScans.length === 0) return null;

  const progress = result?.closure_progress;

  return (
    <section className="rounded-lg border border-border p-4 space-y-3 text-sm">
      <p className="font-medium">Regression / scan diff</p>
      <div className="flex flex-wrap gap-2 items-center">
        <select
          value={baseline}
          onChange={(e) => setBaseline(e.target.value)}
          className="text-xs rounded border border-border bg-background px-2 py-1"
        >
          {otherScans.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={runCompare}
          disabled={loading || !baseline}
          className="text-xs px-3 py-1 rounded bg-primary text-primary-foreground disabled:opacity-50"
        >
          {loading ? "…" : "Compare"}
        </button>
        {targetId ? (
          <button
            type="button"
            onClick={runRetest}
            disabled={retestBusy || !baseline}
            className="text-xs px-3 py-1 rounded border border-border hover:bg-muted disabled:opacity-50"
          >
            {retestBusy ? "…" : "Retest"}
          </button>
        ) : null}
      </div>
      {error ? <p className="text-xs text-red-400">{error}</p> : null}
      {result ? (
        <div className="space-y-3 text-xs">
          <p className="text-muted-foreground">{result.summary}</p>

          {progress ? (
            <div className="rounded border border-emerald-500/30 bg-emerald-500/5 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <p className="font-medium text-emerald-200">Прогресс закрытия</p>
                <span className="text-emerald-300 font-semibold">{progress.progress_pct}%</span>
              </div>
              <div className="h-2 rounded-full bg-muted overflow-hidden">
                <div
                  className="h-full bg-emerald-500 transition-all"
                  style={{ width: `${Math.min(100, progress.progress_pct)}%` }}
                />
              </div>
              <p className="text-muted-foreground">
                Исправлено: {progress.fixed_count} · Новых: {progress.new_count} · Ещё открыто:{" "}
                {progress.still_open_count}
              </p>
            </div>
          ) : null}

          {result.resolved_findings.length > 0 ? (
            <div>
              <p className="font-medium text-emerald-400 mb-1 flex items-center gap-1">
                <CheckCircle2 className="h-3.5 w-3.5" />
                Исправлено ({result.resolved_findings.length})
              </p>
              <ul className="space-y-1">
                {result.resolved_findings.slice(0, 10).map((f, i) => (
                  <li key={i} className="flex items-center gap-2 text-emerald-200/90">
                    <CheckCircle2 className="h-3 w-3 shrink-0" />
                    [{f.severity}] {f.title}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {result.new_findings.length > 0 ? (
            <div>
              <p className="font-medium text-amber-400 mb-1">Новые ({result.new_findings.length})</p>
              <ul className="space-y-1">
                {result.new_findings.slice(0, 8).map((f, i) => (
                  <li key={i}>
                    [{f.severity}] {f.title}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {(result.severity_changes?.length ?? 0) > 0 ? (
            <div>
              <p className="font-medium text-orange-400 mb-1">
                Severity changes ({result.severity_changes!.length})
              </p>
              <ul className="space-y-1">
                {result.severity_changes!.slice(0, 8).map((c, i) => (
                  <li key={i}>
                    {c.title}: {c.severity_before} → {c.severity_after}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {(result.still_open_findings?.length ?? 0) > 0 ? (
            <div>
              <p className="font-medium text-slate-300 mb-1 flex items-center gap-1">
                <CircleDashed className="h-3.5 w-3.5" />
                Ещё открыто ({result.still_open_findings!.length})
              </p>
              <ul className="space-y-1 text-muted-foreground">
                {result.still_open_findings!.slice(0, 6).map((f, i) => (
                  <li key={i}>
                    [{f.severity}] {f.title}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {result.triage_changes.length > 0 ? (
            <div>
              <p className="font-medium mb-1">Triage changes</p>
              <ul className="space-y-1">
                {result.triage_changes.map((t, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-2">
                    {t.title}
                    <TriageBadge status={String(t.triage_before)} />
                    →
                    <TriageBadge status={String(t.triage_after)} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
