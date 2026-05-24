"use client";

import { useState } from "react";
import type { Finding } from "@/lib/api";
import { cn } from "@/lib/utils";

const SEV_STYLES: Record<string, string> = {
  critical: "bg-red-500/20 text-red-400 border-red-500/50",
  high: "bg-orange-500/20 text-orange-400 border-orange-500/50",
  medium: "bg-yellow-500/20 text-yellow-400 border-yellow-500/50",
  low: "bg-green-500/20 text-green-400 border-green-500/50",
  info: "bg-slate-500/20 text-slate-400 border-slate-500/50",
};

interface Props {
  findings: Finding[];
  onSelect?: (f: Finding) => void;
}

export function FindingsTable({ findings, onSelect }: Props) {
  const [filter, setFilter] = useState<string>("all");
  const filtered =
    filter === "all" ? findings : findings.filter((f) => f.severity === filter);

  return (
    <div>
      <div className="flex gap-2 mb-4 flex-wrap">
        {["all", "critical", "high", "medium", "low", "info"].map((s) => (
          <button
            key={s}
            onClick={() => setFilter(s)}
            className={cn(
              "px-3 py-1 rounded-full text-xs border capitalize",
              filter === s ? "bg-primary/20 border-primary" : "border-border"
            )}
          >
            {s}
          </button>
        ))}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">Severity</th>
              <th className="p-2">Title</th>
              <th className="p-2">Category</th>
              <th className="p-2">CVSS</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((f) => (
              <tr key={f.id} className="border-b border-border/50 hover:bg-accent/30">
                <td className="p-2">
                  <span
                    className={cn(
                      "px-2 py-0.5 rounded border text-xs uppercase",
                      SEV_STYLES[f.severity]
                    )}
                  >
                    {f.severity}
                  </span>
                </td>
                <td className="p-2">
                  <button
                    type="button"
                    className="font-medium text-left text-primary hover:underline"
                    onClick={() => onSelect?.(f)}
                  >
                    {f.title}
                  </button>
                </td>
                <td className="p-2 text-muted-foreground">{f.category}</td>
                <td className="p-2">{f.cvss_score?.toFixed(1) ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && (
          <p className="text-center py-8 text-muted-foreground">No findings match filter</p>
        )}
      </div>
    </div>
  );
}
