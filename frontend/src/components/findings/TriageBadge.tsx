"use client";

import { cn } from "@/lib/utils";

const LABELS: Record<string, string> = {
  open: "Open",
  confirmed: "Confirmed",
  false_positive: "False positive",
  needs_client: "Needs client",
  investigating: "Investigating",
};

const STYLES: Record<string, string> = {
  open: "border-slate-500/50 text-slate-300",
  confirmed: "border-green-500/50 text-green-300 bg-green-500/10",
  false_positive: "border-slate-500/50 text-slate-400 line-through",
  needs_client: "border-amber-500/50 text-amber-300 bg-amber-500/10",
  investigating: "border-blue-500/50 text-blue-300 bg-blue-500/10",
};

interface Props {
  status: string;
  className?: string;
}

export function TriageBadge({ status, className }: Props) {
  const key = status || "open";
  return (
    <span
      className={cn(
        "px-2 py-0.5 rounded border text-xs uppercase",
        STYLES[key] || STYLES.open,
        className
      )}
    >
      {LABELS[key] || key}
    </span>
  );
}
