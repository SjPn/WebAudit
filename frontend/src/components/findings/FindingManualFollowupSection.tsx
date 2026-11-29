"use client";

import { useState } from "react";
import Link from "next/link";
import { Copy, ExternalLink } from "lucide-react";
import { cn } from "@/lib/utils";
import { FindingConfidenceBadge, type FindingConfidence } from "./FindingConfidenceBadge";
import {
  FindingResponseDiffTable,
  type ResponseDiff,
} from "./FindingResponseDiffTable";

export interface ManualConcreteStep {
  title: string;
  inject_where: string;
  expect: string;
  payload?: string | null;
  command?: string | null;
  why?: string | null;
  if_not_confirmed?: string | null;
  staging_only?: boolean | null;
}

export interface HttpFindingLink {
  scan_id: string;
  transaction_id: string;
  label: string;
}

async function copyText(text: string) {
  await navigator.clipboard.writeText(text);
}

export function FindingManualFollowupSection({
  summary,
  contextNote,
  confidence,
  responseDiff,
  httpLink,
  pocMarkdown,
  burpRequest,
  concreteSteps,
  methodologySummary,
  sections,
}: {
  summary: string;
  contextNote?: string | null;
  confidence?: FindingConfidence | null;
  responseDiff?: ResponseDiff | null;
  httpLink?: HttpFindingLink | null;
  pocMarkdown?: string | null;
  burpRequest?: string | null;
  concreteSteps: ManualConcreteStep[];
  methodologySummary?: string | null;
  sections: { title: string; items: string[] }[];
}) {
  const [scopeAck, setScopeAck] = useState(false);
  const [copyMsg, setCopyMsg] = useState<string | null>(null);

  if (!concreteSteps.length && !sections.length) return null;

  const hasStaging = concreteSteps.some((s) => s.staging_only);

  const onCopy = async (label: string, text: string) => {
    await copyText(text);
    setCopyMsg(label);
    setTimeout(() => setCopyMsg(null), 2000);
  };

  return (
    <section className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 space-y-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <p className="font-medium text-amber-200">Ручная проверка</p>
        <div className="flex flex-wrap gap-1">
          {pocMarkdown ? (
            <button
              type="button"
              className="inline-flex items-center gap-1 text-[10px] px-2 py-1 rounded border border-amber-500/30 hover:bg-amber-500/10"
              onClick={() => onCopy("PoC", pocMarkdown)}
            >
              <Copy className="h-3 w-3" /> PoC (MD)
            </button>
          ) : null}
          {burpRequest ? (
            <button
              type="button"
              className="inline-flex items-center gap-1 text-[10px] px-2 py-1 rounded border border-amber-500/30 hover:bg-amber-500/10"
              onClick={() => onCopy("Burp", burpRequest)}
            >
              <Copy className="h-3 w-3" /> Burp raw
            </button>
          ) : null}
        </div>
      </div>
      {copyMsg ? <p className="text-[10px] text-green-400">Скопировано: {copyMsg}</p> : null}

      {confidence ? <FindingConfidenceBadge confidence={confidence} /> : null}
      <p className="text-xs text-muted-foreground">{summary}</p>

      {contextNote ? (
        <div className="rounded border border-amber-500/20 bg-background/30 p-2 text-xs text-foreground/90 leading-relaxed">
          <p className="font-semibold text-amber-100/90 mb-1">Контекст сканера</p>
          <p>{contextNote}</p>
        </div>
      ) : null}

      {responseDiff ? <FindingResponseDiffTable diff={responseDiff} /> : null}

      {httpLink ? (
        <Link
          href={`/scans/${httpLink.scan_id}?tab=http&tx=${httpLink.transaction_id}`}
          className="inline-flex items-center gap-1 text-xs text-primary hover:underline"
        >
          <ExternalLink className="h-3 w-3" />
          Открыть запрос в HTTP-истории: {httpLink.label}
        </Link>
      ) : null}

      {hasStaging ? (
        <label className="flex items-start gap-2 text-xs text-muted-foreground cursor-pointer">
          <input
            type="checkbox"
            checked={scopeAck}
            onChange={(e) => setScopeAck(e.target.checked)}
            className="mt-0.5"
          />
          <span>
            Тестирование в рамках авторизованного scope (staging). Тяжёлые команды (sqlmap, hydra,
            RCE-probe) — только с разрешением.
          </span>
        </label>
      ) : null}

      {concreteSteps.length > 0 ? (
        <div className="space-y-2">
          <p className="text-xs font-semibold text-foreground/90">Конкретные шаги</p>
          {concreteSteps.map((step, idx) => {
            const gated = step.staging_only && !scopeAck;
            return (
              <div
                key={`${step.title}-${idx}`}
                className={cn(
                  "rounded border border-amber-500/25 bg-background/40 p-2 text-xs space-y-1",
                  gated && "opacity-60"
                )}
              >
                <div className="flex flex-wrap gap-2 items-center">
                  <p className="font-medium text-foreground">{step.title}</p>
                  {step.staging_only ? (
                    <span className="text-[10px] px-1.5 py-0.5 rounded border border-orange-500/40 text-orange-300">
                      staging only
                    </span>
                  ) : null}
                </div>
                {step.why ? (
                  <p>
                    <span className="text-muted-foreground">Зачем: </span>
                    {step.why}
                  </p>
                ) : null}
                <p>
                  <span className="text-muted-foreground">Куда: </span>
                  <span className="font-mono break-all">{step.inject_where}</span>
                </p>
                {step.payload ? (
                  <p>
                    <span className="text-muted-foreground">Payload: </span>
                    <code className="font-mono break-all text-amber-100/90">{step.payload}</code>
                  </p>
                ) : null}
                <p>
                  <span className="text-muted-foreground">Ожидайте: </span>
                  {step.expect}
                </p>
                {step.if_not_confirmed ? (
                  <p className="text-muted-foreground/90">
                    <span className="text-orange-300/90">Если не подтвердилось: </span>
                    {step.if_not_confirmed}
                  </p>
                ) : null}
                {step.command ? (
                  <pre
                    className={cn(
                      "mt-1 bg-muted/60 p-2 rounded font-mono text-[10px] overflow-x-auto",
                      gated && "blur-sm select-none"
                    )}
                  >
                    {step.command}
                  </pre>
                ) : null}
                {step.command && !gated ? (
                  <button
                    type="button"
                    className="text-[10px] text-primary hover:underline"
                    onClick={() => onCopy(step.title, step.command!)}
                  >
                    Копировать команду
                  </button>
                ) : null}
              </div>
            );
          })}
        </div>
      ) : null}

      {sections.length > 0 ? (
        <div className="space-y-2 border-t border-amber-500/20 pt-2">
          <p className="text-xs font-semibold text-foreground/80">Общий checklist (METHODOLOGY)</p>
          {methodologySummary ? (
            <p className="text-[11px] text-muted-foreground">{methodologySummary}</p>
          ) : null}
          {sections.map((sec) => (
            <div key={sec.title}>
              <p className="text-xs font-semibold text-foreground/80">{sec.title}</p>
              <ul className="list-disc ml-4 text-xs space-y-0.5">
                {sec.items.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      ) : null}
    </section>
  );
}
