"use client";

import { useState } from "react";
import { api, type Finding } from "@/lib/api";
import { TriageBadge } from "@/components/findings/TriageBadge";
import { cn } from "@/lib/utils";

const ACTIONS = [
  { status: "confirmed", label: "Confirm", style: "bg-green-600/20 border-green-500/50 hover:bg-green-600/30" },
  { status: "false_positive", label: "FP", style: "bg-slate-600/20 border-slate-500/50 hover:bg-slate-600/30" },
  { status: "needs_client", label: "Client info", style: "bg-amber-600/20 border-amber-500/50 hover:bg-amber-600/30" },
  { status: "investigating", label: "Investigating", style: "bg-blue-600/20 border-blue-500/50 hover:bg-blue-600/30" },
] as const;

interface Props {
  finding: Finding;
  onUpdated?: (f: Finding) => void;
}

export function FindingTriageBar({ finding, onUpdated }: Props) {
  const [comment, setComment] = useState(finding.triage_comment || "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function applyTriage(status: string) {
    setSaving(true);
    setError(null);
    try {
      const updated = await api.updateFinding(finding.id, {
        triage_status: status,
        triage_comment: comment.trim() || null,
      });
      onUpdated?.(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="rounded-lg border border-border bg-muted/30 p-3 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-medium text-muted-foreground">Triage</span>
        <TriageBadge status={finding.triage_status || "open"} />
      </div>
      <div className="flex flex-wrap gap-1.5">
        {ACTIONS.map((a) => (
          <button
            key={a.status}
            type="button"
            disabled={saving}
            onClick={() => applyTriage(a.status)}
            className={cn(
              "px-2 py-1 rounded border text-xs transition-colors",
              a.style,
              finding.triage_status === a.status && "ring-1 ring-primary"
            )}
          >
            {a.label}
          </button>
        ))}
      </div>
      <textarea
        value={comment}
        onChange={(e) => setComment(e.target.value)}
        placeholder="Комментарий для тикета / SOC…"
        rows={2}
        className="w-full text-xs rounded border border-border bg-background p-2 resize-y"
      />
      {error ? <p className="text-xs text-red-400">{error}</p> : null}
    </section>
  );
}
