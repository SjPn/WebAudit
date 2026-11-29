"use client";

import { ExternalLink } from "lucide-react";

export interface FindingGuidance {
  title_ru?: string;
  impact_ru?: string;
  consequences_ru?: string;
  prevalence_ru?: string;
  remediation_steps?: string[];
  references?: { label: string; url: string }[];
}

export function FindingGuidanceSection({ guidance }: { guidance: FindingGuidance }) {
  const steps = guidance.remediation_steps ?? [];
  const refs = guidance.references ?? [];

  return (
    <section className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 space-y-3">
      <p className="font-medium text-sky-200">
        {guidance.title_ru ?? "Контекст для команды"}
      </p>
      <p className="text-xs text-sky-100/70">
        Мы описываем риск понятным языком — без запугивания. Ниже — что это значит для бизнеса.
      </p>

      {guidance.impact_ru ? (
        <div>
          <p className="text-xs font-semibold text-foreground/90 mb-0.5">Чем грозит</p>
          <p className="text-sm text-muted-foreground">{guidance.impact_ru}</p>
        </div>
      ) : null}

      {guidance.consequences_ru ? (
        <div>
          <p className="text-xs font-semibold text-foreground/90 mb-0.5">
            К чему может привести
          </p>
          <p className="text-sm text-muted-foreground">{guidance.consequences_ru}</p>
        </div>
      ) : null}

      {guidance.prevalence_ru ? (
        <div>
          <p className="text-xs font-semibold text-foreground/90 mb-0.5">
            Распространённость и контекст
          </p>
          <p className="text-sm text-muted-foreground">{guidance.prevalence_ru}</p>
        </div>
      ) : null}

      {steps.length > 0 ? (
        <div>
          <p className="text-xs font-semibold text-foreground/90 mb-1">Шаги для разработки</p>
          <ol className="list-decimal ml-4 space-y-1 text-sm text-muted-foreground">
            {steps.map((step, i) => (
              <li key={i}>{step}</li>
            ))}
          </ol>
        </div>
      ) : null}

      {refs.length > 0 ? (
        <div>
          <p className="text-xs font-semibold text-foreground/90 mb-1">Где читать</p>
          <ul className="space-y-1">
            {refs.map((r) => (
              <li key={r.url}>
                <a
                  href={r.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center gap-1 text-primary hover:underline text-xs break-all"
                >
                  <ExternalLink className="h-3 w-3 shrink-0" />
                  {r.label}
                </a>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
