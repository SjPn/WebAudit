"use client";

import { useState } from "react";
import type { ReactNode } from "react";
import { api, type ScanEvent } from "@/lib/api";
import type { ScanActivityDetail } from "@/lib/scanActivity";
import { cn } from "@/lib/utils";
import {
  getActivityDetail,
  getEventModule,
  moduleLabel,
  resolveModuleResult,
  verdictForDisplay,
  verdictLabelText,
  VERDICT_STYLES,
} from "@/lib/scanActivity";
import { ModuleResultSection } from "@/components/scan/ModuleResultSection";

function DetailRow({
  label,
  children,
  large,
}: {
  label: string;
  children: ReactNode;
  large?: boolean;
}) {
  if (!children) return null;
  return (
    <div className="border-b border-border/50 pb-4 last:border-0">
      <p className="text-sm font-semibold uppercase tracking-wide text-muted-foreground mb-2">
        {label}
      </p>
      <div className={cn("text-foreground/90", large ? "text-base leading-relaxed" : "text-sm")}>
        {children}
      </div>
    </div>
  );
}

export function ScanEventDetailContent({
  event,
  allEvents = [],
  onEventUpdate,
}: {
  event: ScanEvent;
  allEvents?: ScanEvent[];
  onEventUpdate?: (ev: ScanEvent) => void;
}) {
  const d = getActivityDetail(event);
  const moduleOutcome = resolveModuleResult(event, allEvents.length ? allEvents : [event]);
  const verdict = verdictForDisplay(event, allEvents);
  const mod = moduleLabel(getEventModule(event));
  const [explaining, setExplaining] = useState(false);
  const [explainError, setExplainError] = useState<string | null>(null);

  const runExplain = async () => {
    setExplaining(true);
    setExplainError(null);
    try {
      const res = await api.explainScanEvent(event.scan_id, event.id);
      const updated: ScanEvent = {
        ...event,
        detail: {
          ...event.detail,
          ai_explanation: res.explanation,
          ai_explanation_sources: res.sources,
        },
      };
      onEventUpdate?.(updated);
    } catch (e) {
      setExplainError(e instanceof Error ? e.message : "Explain failed");
    } finally {
      setExplaining(false);
    }
  };

  const pb = d.vault_playbook;

  return (
    <div className="h-full flex flex-col">
      <div className="flex flex-wrap gap-2 mb-4 pb-3 border-b border-border/60">
        <span
          className={cn(
            "text-sm px-2.5 py-1 rounded border font-medium",
            VERDICT_STYLES[verdict]
          )}
        >
          {verdictLabelText(event, allEvents)}
        </span>
        <span className="text-sm px-2.5 py-1 rounded border border-border text-muted-foreground">
          {mod}
        </span>
        <span className="text-sm px-2.5 py-1 rounded border border-border text-muted-foreground">
          {event.event_type}
        </span>
        {event.created_at && (
          <time className="text-sm text-muted-foreground ml-auto tabular-nums">
            {new Date(event.created_at).toLocaleString()}
          </time>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2 mb-3">
        <h3 className="text-lg font-semibold leading-snug flex-1 min-w-[200px]">{event.message}</h3>
        <button
          type="button"
          onClick={runExplain}
          disabled={explaining}
          className="text-sm px-3 py-1.5 rounded-md border border-primary/50 text-primary hover:bg-primary/10 disabled:opacity-50"
        >
          {explaining ? "Объясняю…" : "Explain (RAG)"}
        </button>
      </div>
      {explainError && (
        <p className="text-sm text-red-400 mb-3">{explainError}</p>
      )}

      <div className="space-y-4 overflow-y-auto flex-1 pr-2">
        {pb && (pb.goal || pb.why) && (
          <div className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-4 space-y-2">
            <p className="text-sm font-semibold text-sky-300">Цель фазы</p>
            {pb.goal && <p className="text-base">{pb.goal}</p>}
            {pb.why && (
              <p className="text-sm text-muted-foreground">
                <span className="font-medium text-foreground/80">Зачем: </span>
                {pb.why}
              </p>
            )}
            {pb.techniques && pb.techniques.length > 0 && (
              <ul className="text-sm list-disc list-inside text-muted-foreground">
                {pb.techniques.map((t, i) => (
                  <li key={i}>{t}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        <DetailRow label="Шаг" large>
          <p>{d.step || event.message}</p>
          {typeof d.attempt === "number" && typeof d.total === "number" && d.total > 0 ? (
            <p className="text-sm text-muted-foreground mt-1">
              Прогресс: {d.attempt} / {d.total}
            </p>
          ) : null}
        </DetailRow>

        {d.reasoning && (
          <DetailRow label="Почему так (анализ)" large>
            <p>{d.reasoning}</p>
          </DetailRow>
        )}

        {d.ai_explanation && (
          <DetailRow label="AI Explain (Vault RAG)" large>
            <p className="whitespace-pre-wrap">{d.ai_explanation}</p>
            {d.ai_explanation_sources && d.ai_explanation_sources.length > 0 && (
              <ul className="mt-3 text-xs text-muted-foreground space-y-1">
                {d.ai_explanation_sources.map((s, i) => (
                  <li key={i}>
                    {s.source}
                    {s.score ? ` (score ${s.score})` : ""}
                  </li>
                ))}
              </ul>
            )}
          </DetailRow>
        )}

        {d.steps && d.steps.length > 0 && (
          <DetailRow label="Выполненные шаги">
            <ol className="list-decimal list-inside space-y-2 text-base">
              {d.steps.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          </DetailRow>
        )}

        {(d.command || d.http_method || d.url) && (
          <DetailRow label="Команда / запрос">
            <pre className="text-sm font-mono bg-muted/50 p-4 rounded-lg overflow-x-auto whitespace-pre-wrap">
              {d.command || [d.http_method, d.url].filter(Boolean).join(" ") || "—"}
            </pre>
          </DetailRow>
        )}

        {d.request_summary && (
          <DetailRow label="Запрос">
            <pre className="text-sm font-mono bg-muted/50 p-3 rounded-lg whitespace-pre-wrap">
              {d.request_summary}
            </pre>
          </DetailRow>
        )}

        {(d.response_summary || (typeof d.output === "string" && d.output)) && (
          <DetailRow label="Ответ сервера / вывод" large>
            <div className="space-y-2">
              <p className="text-xs text-muted-foreground">
                Ответ целевого сайта или вывод команды (nmap, login attempt) на запрос выше.
              </p>
              {(d.tool || d.exit_code !== undefined) && (
                <p className="text-xs text-muted-foreground">
                  {d.tool ? `tool: ${String(d.tool)}` : null}
                  {d.exit_code !== undefined ? ` · exit: ${String(d.exit_code)}` : null}
                </p>
              )}
              <pre className="text-sm font-mono bg-muted/50 p-4 rounded-lg whitespace-pre-wrap max-h-[min(70vh,32rem)] overflow-y-auto">
                {d.response_summary || String(d.output)}
              </pre>
            </div>
          </DetailRow>
        )}

        {moduleOutcome ? (
          <ModuleResultSection
            result={moduleOutcome.result}
            role={moduleOutcome.role}
            fromSibling={moduleOutcome.fromSibling}
            moduleId={getEventModule(event)}
          />
        ) : null}

        {d.reproduction && d.reproduction.length > 0 && (
          <DetailRow label="Воспроизведение">
            <ol className="list-decimal list-inside space-y-1 font-mono text-sm">
              {d.reproduction.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          </DetailRow>
        )}

        {hasExtraDetail(d) && (
          <DetailRow label="Дополнительно">
            <pre className="text-sm font-mono bg-muted/50 p-4 rounded-lg overflow-x-auto max-h-48">
              {JSON.stringify(stripKnownKeys(d), null, 2)}
            </pre>
          </DetailRow>
        )}
      </div>
    </div>
  );
}

const KNOWN_KEYS = new Set([
  "module",
  "step",
  "command",
  "http_method",
  "url",
  "verdict",
  "reasoning",
  "steps",
  "request_summary",
  "response_summary",
  "output",
  "tool",
  "exit_code",
  "reproduction",
  "result",
  "result_role",
  "phase",
  "vault_playbook",
  "ai_explanation",
  "ai_explanation_sources",
]);

function stripKnownKeys(d: ScanActivityDetail): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(d)) {
    if (!KNOWN_KEYS.has(k)) out[k] = v;
  }
  return out;
}

function hasExtraDetail(d: ScanActivityDetail): boolean {
  return Object.keys(stripKnownKeys(d)).length > 0;
}
