"use client";

import { cn } from "@/lib/utils";
import { HelpCircle } from "lucide-react";

export interface FindingConfidence {
  level: string;
  reason: string;
  why_not_100?: string;
}

const LEVEL_STYLES: Record<string, string> = {
  confirmed: "bg-green-500/20 text-green-300 border-green-500/40",
  unconfirmed: "bg-amber-500/20 text-amber-200 border-amber-500/40",
  likely_fp: "bg-slate-500/20 text-slate-300 border-slate-500/40",
};

const LEVEL_LABELS: Record<string, string> = {
  confirmed: "Подтверждено",
  unconfirmed: "Не подтверждено",
  likely_fp: "Вероятно FP",
};

export function FindingConfidenceBadge({ confidence }: { confidence: FindingConfidence }) {
  const level = confidence.level || "unconfirmed";
  const showWhy = level !== "confirmed" && confidence.why_not_100;

  return (
    <div className="space-y-2">
      <div
        className={cn(
          "rounded border px-2 py-1 text-xs",
          LEVEL_STYLES[level] ?? LEVEL_STYLES.unconfirmed
        )}
      >
        <span className="font-semibold">{LEVEL_LABELS[level] ?? level}</span>
        <span className="text-muted-foreground"> — {confidence.reason}</span>
      </div>
      {showWhy ? (
        <div className="rounded border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-muted-foreground flex gap-2">
          <HelpCircle className="h-3.5 w-3.5 text-amber-300 shrink-0 mt-0.5" />
          <div>
            <p className="font-medium text-amber-200 mb-0.5">Почему не 100% уверены</p>
            <p className="leading-relaxed">{confidence.why_not_100}</p>
          </div>
        </div>
      ) : null}
    </div>
  );
}
