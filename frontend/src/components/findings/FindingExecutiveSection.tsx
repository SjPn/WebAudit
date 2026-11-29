"use client";

import { Briefcase } from "lucide-react";
import type { FindingRemediation } from "./FindingRemediationSection";

export function FindingExecutiveSection({ remediation }: { remediation: FindingRemediation }) {
  const text =
    remediation.executive_summary_ru ||
    remediation.client_message ||
    remediation.caring_intro;
  if (!text) return null;

  return (
    <section className="rounded-lg border border-violet-500/40 bg-violet-500/10 p-4 space-y-2">
      <div className="flex items-center gap-2">
        <Briefcase className="h-4 w-4 text-violet-300" />
        <p className="font-medium text-violet-100">Для руководства</p>
      </div>
      <p className="text-sm text-muted-foreground leading-relaxed">{text}</p>
      {remediation.sla_ru ? (
        <p className="text-xs text-violet-200/90">{remediation.sla_ru}</p>
      ) : null}
      {remediation.priority_ru ? (
        <p className="text-xs text-muted-foreground">
          <span className="font-medium text-foreground">Приоритет:</span> {remediation.priority_ru}
        </p>
      ) : null}
    </section>
  );
}
