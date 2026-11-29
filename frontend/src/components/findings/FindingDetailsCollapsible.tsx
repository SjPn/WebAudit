"use client";

import { useState } from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import type { VulnLink } from "@/lib/vulnReferences";
import { ExternalLink } from "lucide-react";
import { FindingExposedContent, stripExposedFromEvidence } from "./FindingExposedContent";
import { FindingResponseDiffTable, type ResponseDiff } from "./FindingResponseDiffTable";
import type { ManualConcreteStep } from "./FindingManualFollowupSection";

export function FindingDetailsCollapsible({
  evidence,
  docLinks,
  responseDiff,
  concreteSteps,
  methodologySections,
  methodologySummary,
  aiAnalysis,
  infraHints,
  proof,
  attempts,
}: {
  evidence: Record<string, unknown> | null;
  docLinks: VulnLink[];
  responseDiff?: ResponseDiff | null;
  concreteSteps?: ManualConcreteStep[];
  methodologySections?: { title: string; items: string[] }[];
  methodologySummary?: string | null;
  aiAnalysis?: string | null;
  infraHints?: { id: string; title: string; commands: string[] }[];
  proof?: string | null;
  attempts?: unknown[];
}) {
  const [open, setOpen] = useState(false);
  const stripped = evidence ? stripExposedFromEvidence(evidence) : null;
  const { guidance: _g, ...evRest } = (stripped ?? {}) as Record<string, unknown>;
  const hasEvidence = Object.keys(evRest).length > 0;
  const hasMethodology = (methodologySections?.length ?? 0) > 0;
  const extraSteps = (concreteSteps ?? []).filter((s) => s.why || s.expect);

  const hasInfra = (infraHints?.length ?? 0) > 0;
  const hasAttempts = (attempts?.length ?? 0) > 0;
  if (
    !hasEvidence &&
    docLinks.length === 0 &&
    !responseDiff &&
    !hasMethodology &&
    !aiAnalysis &&
    !hasInfra &&
    !proof &&
    !hasAttempts
  ) {
    return null;
  }

  return (
    <div className="border border-border/60 rounded-lg">
      <button
        type="button"
        className="w-full flex items-center justify-between gap-2 px-3 py-2 text-xs text-muted-foreground hover:bg-muted/40"
        onClick={() => setOpen((v) => !v)}
      >
        <span>Технические детали и ссылки (необязательно)</span>
        <ChevronDown className={cn("h-4 w-4 transition-transform", open && "rotate-180")} />
      </button>
      {open ? (
        <div className="px-3 pb-3 space-y-3 border-t border-border/40">
          {docLinks.length > 0 ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Справка</p>
              <ul className="space-y-1">
                {docLinks.slice(0, 3).map((link) => (
                  <li key={link.href}>
                    <a
                      href={link.href}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-primary hover:underline text-xs break-all"
                    >
                      <ExternalLink className="h-3 w-3 shrink-0" />
                      {link.label}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {responseDiff ? <FindingResponseDiffTable diff={responseDiff} /> : null}

          <FindingExposedContent evidence={evidence ?? undefined} />

          {extraSteps.length > 0 ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Детали шагов</p>
              {extraSteps.slice(0, 3).map((step, idx) => (
                <div key={idx} className="text-[11px] text-muted-foreground mb-2">
                  <p className="font-medium text-foreground">{step.title}</p>
                  {step.expect ? <p>Ожидание: {step.expect}</p> : null}
                  {step.if_not_confirmed ? <p>Если нет: {step.if_not_confirmed}</p> : null}
                </div>
              ))}
            </div>
          ) : null}

          {hasMethodology ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Checklist METHODOLOGY</p>
              {methodologySummary ? (
                <p className="text-[11px] text-muted-foreground mb-1">{methodologySummary}</p>
              ) : null}
              {methodologySections?.map((sec) => (
                <div key={sec.title} className="mb-2">
                  <p className="text-[11px] font-medium">{sec.title}</p>
                  <ul className="list-disc ml-4 text-[11px] text-muted-foreground">
                    {sec.items.slice(0, 5).map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          ) : null}

          {hasEvidence ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Evidence (JSON)</p>
              <pre className="bg-muted p-2 rounded text-[10px] overflow-x-auto max-h-36">
                {JSON.stringify(evRest, null, 2)}
              </pre>
            </div>
          ) : null}

          {proof ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Доказательство</p>
              <p className="text-[11px] text-muted-foreground">{proof}</p>
            </div>
          ) : null}

          {hasAttempts ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Журнал попыток</p>
              <pre className="bg-muted p-2 rounded text-[10px] overflow-x-auto max-h-28">
                {JSON.stringify(attempts, null, 2)}
              </pre>
            </div>
          ) : null}

          {hasInfra ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">Infra hints</p>
              {infraHints!.map((h) => (
                <div key={h.id} className="mb-2">
                  <p className="text-[11px] font-medium">{h.title}</p>
                  <pre className="text-[10px] font-mono bg-muted/50 p-2 rounded whitespace-pre-wrap">
                    {(h.commands || []).slice(0, 4).join("\n")}
                  </pre>
                </div>
              ))}
            </div>
          ) : null}

          {aiAnalysis ? (
            <div>
              <p className="text-[10px] font-semibold text-muted-foreground mb-1">AI</p>
              <pre className="bg-muted p-2 rounded text-[10px] whitespace-pre-wrap max-h-32 overflow-y-auto">
                {aiAnalysis}
              </pre>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
