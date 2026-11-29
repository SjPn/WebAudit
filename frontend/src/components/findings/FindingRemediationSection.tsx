"use client";

import { useState } from "react";
import { Copy, Check, Heart, RefreshCw, Wrench, Zap } from "lucide-react";

export interface RemediationFixOption {
  title: string;
  description: string;
  use_case?: string;
  commands?: string[];
  effort?: string;
  owner_role?: string;
  quick_win?: boolean;
}

export interface FindingRemediation {
  caring_intro?: string;
  why_we_report?: string;
  client_message?: string;
  priority_ru?: string;
  sla_ru?: string;
  executive_summary_ru?: string;
  suggested_assignee?: string;
  /** Plain-language description of the vulnerable behaviour now. */
  current_state_ru?: string | null;
  /** Typical anti-pattern / broken code (not the target's real source). */
  vulnerable_snippet?: string[];
  fix_options?: RemediationFixOption[];
  retest_hint?: string;
  next_steps_for_client?: string[];
}

function CopyCommandsButton({ commands }: { commands: string[] }) {
  const [copied, setCopied] = useState(false);
  const text = commands.filter(Boolean).join("\n");
  if (!text.trim()) return null;

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      /* ignore */
    }
  }

  return (
    <button
      type="button"
      onClick={copy}
      className="inline-flex items-center gap-1 text-[10px] px-2 py-1 rounded border border-border hover:bg-muted"
    >
      {copied ? <Check className="h-3 w-3 text-green-400" /> : <Copy className="h-3 w-3" />}
      {copied ? "Скопировано" : "Скопировать команды"}
    </button>
  );
}

export function FindingRemediationSection({
  remediation,
  onRetest,
  retestBusy,
}: {
  remediation: FindingRemediation;
  onRetest?: () => void;
  retestBusy?: boolean;
}) {
  const options = remediation.fix_options ?? [];
  const nextSteps = remediation.next_steps_for_client ?? [];
  if (!remediation.caring_intro && options.length === 0 && nextSteps.length === 0) return null;

  return (
    <section className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Heart className="h-4 w-4 text-emerald-300" />
          <p className="font-medium text-emerald-100">Как мы помогаем закрыть риск</p>
        </div>
        {onRetest ? (
          <button
            type="button"
            onClick={onRetest}
            disabled={retestBusy}
            className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-emerald-500/50 text-emerald-100 hover:bg-emerald-500/20 disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${retestBusy ? "animate-spin" : ""}`} />
            {retestBusy ? "Запуск…" : "Retest этой находки"}
          </button>
        ) : null}
      </div>

      {remediation.caring_intro ? (
        <p className="text-sm text-muted-foreground leading-relaxed">{remediation.caring_intro}</p>
      ) : null}

      {remediation.why_we_report ? (
        <p className="text-xs text-muted-foreground/90 leading-relaxed border-l-2 border-emerald-500/40 pl-3">
          {remediation.why_we_report}
        </p>
      ) : null}

      {remediation.sla_ru ? (
        <p className="text-xs rounded bg-blue-500/10 border border-blue-500/30 px-2 py-1.5 text-blue-200">
          {remediation.sla_ru}
        </p>
      ) : null}

      {remediation.priority_ru ? (
        <p className="text-xs rounded bg-emerald-500/15 border border-emerald-500/30 px-2 py-1.5 text-emerald-100">
          <span className="font-semibold">Приоритет: </span>
          {remediation.priority_ru}
        </p>
      ) : null}

      {remediation.suggested_assignee ? (
        <p className="text-xs text-muted-foreground">
          <span className="font-medium text-foreground">Рекомендуемый исполнитель:</span>{" "}
          {remediation.suggested_assignee}
        </p>
      ) : null}

      {nextSteps.length > 0 ? (
        <div className="rounded border border-emerald-500/25 bg-emerald-500/5 p-3 space-y-1">
          <p className="text-xs font-semibold text-emerald-100">Следующие шаги для команды</p>
          <ul className="text-xs text-muted-foreground space-y-1 list-disc pl-4">
            {nextSteps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {options.map((opt, i) => (
        <div key={i} className="rounded border border-border/60 bg-background/40 p-3 space-y-2">
          <div className="flex items-start gap-2">
            <Wrench className="h-3.5 w-3.5 text-emerald-400 mt-0.5 shrink-0" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <p className="text-sm font-semibold text-foreground">{opt.title}</p>
                {opt.quick_win ? (
                  <span className="inline-flex items-center gap-0.5 text-[10px] px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 border border-amber-500/30">
                    <Zap className="h-2.5 w-2.5" />
                    быстрый win
                  </span>
                ) : null}
              </div>
              {opt.owner_role ? (
                <p className="text-[10px] text-emerald-300/90 mt-0.5">
                  Кто делает: {opt.owner_role}
                </p>
              ) : null}
              <p className="text-xs text-muted-foreground mt-1">{opt.description}</p>
              {opt.use_case ? (
                <p className="text-xs text-emerald-200/80 mt-1">
                  <span className="font-medium">Когда применять:</span> {opt.use_case}
                </p>
              ) : null}
            </div>
          </div>
          {(opt.commands ?? []).filter(Boolean).length > 0 ? (
            <>
              <CopyCommandsButton commands={opt.commands ?? []} />
              <pre className="text-[10px] font-mono bg-muted/60 p-2 rounded overflow-x-auto whitespace-pre-wrap">
                {(opt.commands ?? []).filter(Boolean).join("\n")}
              </pre>
            </>
          ) : null}
        </div>
      ))}

      {remediation.retest_hint ? (
        <p className="text-xs text-muted-foreground italic">{remediation.retest_hint}</p>
      ) : null}
    </section>
  );
}
