"use client";

import { Download } from "lucide-react";
import { apiBase } from "@/lib/api";

interface Props {
  findingId: string;
  scanId?: string;
}

const FORMATS = [
  { key: "jira", label: "Jira MD" },
  { key: "gitlab", label: "GitLab MD" },
  { key: "csv", label: "CSV" },
  { key: "siem", label: "SIEM JSON" },
  { key: "observables", label: "Observables" },
] as const;

export function FindingExportMenu({ findingId, scanId }: Props) {
  const base = apiBase();

  return (
    <section className="flex flex-wrap gap-1.5 items-center">
      <span className="text-xs text-muted-foreground mr-1">Export</span>
      {FORMATS.map((f) => (
        <a
          key={f.key}
          href={`${base}/api/v1/findings/${findingId}/export?format=${f.key}`}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-border hover:bg-muted"
        >
          <Download className="h-3 w-3" />
          {f.label}
        </a>
      ))}
      {scanId ? (
        <a
          href={`${base}/api/v1/scans/${scanId}/findings/export.csv`}
          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-border hover:bg-muted"
        >
          <Download className="h-3 w-3" />
          Scan CSV
        </a>
      ) : null}
    </section>
  );
}
