"use client";

import { useState } from "react";
import { Copy, Check, RefreshCw } from "lucide-react";
import type { Finding } from "@/lib/api";
import type { FindingGuidance } from "./FindingGuidanceSection";
import type { FindingRemediation } from "./FindingRemediationSection";
import type { ManualConcreteStep } from "./FindingManualFollowupSection";
import {
  collectFixSteps,
  collectVerifyCommands,
  findingEssence,
  primaryImpact,
} from "@/lib/findingDisplay";
import { cn } from "@/lib/utils";

function CopyBlock({ label, text }: { label: string; text: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] uppercase tracking-wide text-muted-foreground">{label}</span>
        <button
          type="button"
          className="inline-flex items-center gap-1 text-[10px] text-primary hover:underline"
          onClick={async () => {
            await navigator.clipboard.writeText(text);
            setCopied(true);
            setTimeout(() => setCopied(false), 2000);
          }}
        >
          {copied ? <Check className="h-3 w-3 text-green-400" /> : <Copy className="h-3 w-3" />}
          {copied ? "Скопировано" : "Копировать"}
        </button>
      </div>
      <pre className="bg-muted/80 p-2.5 rounded text-[11px] font-mono overflow-x-auto whitespace-pre-wrap border border-border/50">
        {text}
      </pre>
    </div>
  );
}

const BLOCK = "rounded-lg border p-3 space-y-2";

export function FindingActionPlan({
  finding,
  guidance,
  remediation,
  curlPoc,
  concreteSteps,
  onRetest,
  retestBusy,
  extraVerifyCommands,
}: {
  finding: Finding;
  guidance?: FindingGuidance | null;
  remediation?: FindingRemediation | null;
  curlPoc?: string | null;
  concreteSteps?: ManualConcreteStep[];
  onRetest?: () => void;
  retestBusy?: boolean;
  extraVerifyCommands?: string[];
}) {
  const essence = findingEssence(finding, guidance);
  const impact = primaryImpact(guidance);
  const fixSteps = collectFixSteps(remediation, guidance);
  const verifyCmds = collectVerifyCommands(
    finding,
    curlPoc ?? null,
    concreteSteps,
    extraVerifyCommands
  );
  const confirmed = Boolean(finding.evidence?.confirmed || finding.evidence?.proof);

  return (
    <div className="space-y-3">
      {confirmed ? (
        <p className="text-xs px-2 py-1 rounded border border-green-500/40 bg-green-500/10 text-green-300">
          Подтверждено сканером — сигнал воспроизводим, ниже шаги для ручной проверки и фикса.
        </p>
      ) : (
        <p className="text-xs px-2 py-1 rounded border border-amber-500/40 bg-amber-500/10 text-amber-200">
          Требует ручной проверки — используйте блок «Перепроверка».
        </p>
      )}

      <div className={cn(BLOCK, "border-sky-500/35 bg-sky-500/5")}>
        <p className="text-xs font-bold text-sky-300 uppercase tracking-wide">1. Суть</p>
        <p className="text-sm text-foreground leading-relaxed">{essence}</p>
        <p className="text-[11px] text-muted-foreground">
          {finding.category}
          {finding.evidence?.url ? (
            <>
              {" · "}
              <span className="font-mono break-all">{String(finding.evidence.url)}</span>
            </>
          ) : null}
        </p>
      </div>

      {impact ? (
        <div className={cn(BLOCK, "border-orange-500/35 bg-orange-500/5")}>
          <p className="text-xs font-bold text-orange-300 uppercase tracking-wide">2. Влияние</p>
          <p className="text-sm text-muted-foreground leading-relaxed">{impact}</p>
        </div>
      ) : null}

      {remediation?.current_state_ru || (remediation?.vulnerable_snippet?.length ?? 0) > 0 ? (
        <div className={cn(BLOCK, "border-rose-500/35 bg-rose-500/5")}>
          <p className="text-xs font-bold text-rose-300 uppercase tracking-wide">3. Как сейчас</p>
          {remediation?.current_state_ru ? (
            <p className="text-sm text-muted-foreground leading-relaxed">
              {remediation.current_state_ru}
            </p>
          ) : null}
          {(remediation?.vulnerable_snippet?.length ?? 0) > 0 ? (
            <CopyBlock
              label="Типичный кривой фрагмент (антипаттерн, не исходник цели)"
              text={(remediation?.vulnerable_snippet ?? []).join("\n")}
            />
          ) : null}
        </div>
      ) : null}

      {fixSteps.length > 0 ? (
        <div className={cn(BLOCK, "border-emerald-500/35 bg-emerald-500/5")}>
          <p className="text-xs font-bold text-emerald-300 uppercase tracking-wide">4. Как исправить</p>
          <ol className="space-y-2 text-sm text-muted-foreground list-none">
            {fixSteps.map((item, i) => (
              <li key={i} className="space-y-1">
                <p>
                  <span className="text-emerald-200/90 font-medium">{i + 1}. </span>
                  {item.text}
                </p>
                {item.commands?.length ? (
                  <pre className="text-[10px] font-mono bg-muted/60 p-2 rounded overflow-x-auto">
                    {item.commands.join("\n")}
                  </pre>
                ) : null}
              </li>
            ))}
          </ol>
          {remediation?.suggested_assignee ? (
            <p className="text-[11px] text-muted-foreground pt-1">
              Исполнитель: <span className="text-foreground">{remediation.suggested_assignee}</span>
            </p>
          ) : null}
        </div>
      ) : null}

      <div className={cn(BLOCK, "border-violet-500/35 bg-violet-500/5")}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="text-xs font-bold text-violet-300 uppercase tracking-wide">5. Перепроверка</p>
          {onRetest ? (
            <button
              type="button"
              onClick={onRetest}
              disabled={retestBusy}
              className="inline-flex items-center gap-1 text-[10px] px-2 py-1 rounded border border-violet-500/40 hover:bg-violet-500/10 disabled:opacity-50"
            >
              <RefreshCw className={cn("h-3 w-3", retestBusy && "animate-spin")} />
              {retestBusy ? "Запуск…" : "Retest в WEBAUDIT"}
            </button>
          ) : null}
        </div>
        {remediation?.retest_hint ? (
          <p className="text-xs text-muted-foreground">{remediation.retest_hint}</p>
        ) : null}
        {verifyCmds.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            Повторите запрос из карточки находки в Burp или браузере и сравните ответ с baseline.
          </p>
        ) : (
          verifyCmds.map((cmd, i) => (
            <CopyBlock key={i} label={i === 0 ? "Команда" : `Шаг ${i + 1}`} text={cmd} />
          ))
        )}
      </div>
    </div>
  );
}
