"use client";

import { useEffect, useState } from "react";
import { api, apiBase } from "@/lib/api";
import { FindingConfidenceBadge } from "@/components/findings/FindingConfidenceBadge";
import { Copy, Download } from "lucide-react";

interface SocPlaybookStep {
  title: string;
  action: string;
  siem_hint?: string;
  expect?: string;
}

interface SocBundle {
  confidence: { level: string; reason: string };
  observables: { observables: { type: string; value: string; note?: string }[] };
  soc_playbook: { steps: SocPlaybookStep[]; d3fend?: string; waf_note?: string | null };
  mitre: { technique_id?: string; technique_name?: string; owasp_wstg?: string };
  asset_context?: Record<string, string | null> | null;
  har_replay?: { har_path: string; hint: string; playwright_hint?: string };
}

interface Props {
  findingId: string;
}

export function FindingSocSection({ findingId }: Props) {
  const [bundle, setBundle] = useState<SocBundle | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api
      .getFindingSoc(findingId)
      .then((data) => {
        if (!cancelled) setBundle(data as unknown as SocBundle);
      })
      .catch(() => {
        if (!cancelled) setBundle(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId]);

  async function copyObservables() {
    const text = JSON.stringify(bundle?.observables, null, 2);
    await navigator.clipboard.writeText(text);
  }

  if (loading) return <p className="text-xs text-muted-foreground">Загрузка SOC-контекста…</p>;
  if (!bundle) return <p className="text-xs text-muted-foreground">SOC-данные недоступны.</p>;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <FindingConfidenceBadge confidence={bundle.confidence} />
        {bundle.mitre.technique_id ? (
          <span className="text-xs px-2 py-0.5 rounded border border-border text-muted-foreground">
            {bundle.mitre.technique_id} — {bundle.mitre.technique_name}
          </span>
        ) : null}
      </div>

      {bundle.asset_context ? (
        <section className="rounded-lg border border-violet-500/30 bg-violet-500/5 p-3 text-xs space-y-1">
          <p className="font-medium text-violet-200">Asset context</p>
          {bundle.asset_context.environment ? (
            <p>
              <span className="text-muted-foreground">Env:</span> {bundle.asset_context.environment}
            </p>
          ) : null}
          {bundle.asset_context.business_context ? (
            <p>{bundle.asset_context.business_context}</p>
          ) : null}
          {bundle.asset_context.roe_restrictions ? (
            <p className="text-amber-300">ROE: {bundle.asset_context.roe_restrictions}</p>
          ) : null}
        </section>
      ) : null}

      {bundle.soc_playbook.waf_note ? (
        <section className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3 text-xs">
          <p className="font-medium text-amber-200">WAF correlation</p>
          <p>{bundle.soc_playbook.waf_note}</p>
        </section>
      ) : null}

      <section>
        <p className="font-medium text-sm mb-2">SOC playbook (15 min)</p>
        <ol className="space-y-3">
          {bundle.soc_playbook.steps.map((step, i) => (
            <li key={i} className="rounded border border-border p-2 text-xs">
              <p className="font-semibold">{step.title}</p>
              <p className="mt-1 text-muted-foreground">{step.action}</p>
              {step.siem_hint ? (
                <pre className="mt-2 bg-muted p-2 rounded font-mono text-[10px] overflow-x-auto">
                  {step.siem_hint}
                </pre>
              ) : null}
              {step.expect ? <p className="mt-1 text-green-300/80">→ {step.expect}</p> : null}
            </li>
          ))}
        </ol>
        {bundle.soc_playbook.d3fend ? (
          <p className="mt-2 text-xs text-muted-foreground">{bundle.soc_playbook.d3fend}</p>
        ) : null}
      </section>

      <section>
        <div className="flex items-center justify-between mb-2">
          <p className="font-medium text-sm">IOCs / observables</p>
          <div className="flex gap-1">
            <button
              type="button"
              onClick={copyObservables}
              className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-border hover:bg-muted"
            >
              <Copy className="h-3 w-3" /> JSON
            </button>
            <a
              href={`${apiBase()}/api/v1/findings/${findingId}/export?format=siem`}
              className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-border hover:bg-muted"
            >
              <Download className="h-3 w-3" /> SIEM
            </a>
          </div>
        </div>
        <ul className="text-xs font-mono space-y-1">
          {(bundle.observables.observables || []).map((o, i) => (
            <li key={i} className="break-all">
              <span className="text-muted-foreground">{o.type}:</span> {o.value}
            </li>
          ))}
        </ul>
      </section>

      {bundle.har_replay ? (
        <section className="rounded-lg border border-cyan-500/30 bg-cyan-500/5 p-3 text-xs">
          <p className="font-medium text-cyan-200">HAR / browser replay</p>
          <p className="mt-1">{bundle.har_replay.hint}</p>
          <pre className="mt-2 bg-muted p-2 rounded overflow-x-auto">{bundle.har_replay.har_path}</pre>
          {bundle.har_replay.playwright_hint ? (
            <pre className="mt-1 bg-muted p-2 rounded overflow-x-auto">{bundle.har_replay.playwright_hint}</pre>
          ) : null}
        </section>
      ) : null}
    </div>
  );
}
