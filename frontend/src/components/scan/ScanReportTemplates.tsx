"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Download } from "lucide-react";

interface Props {
  scanId: string;
}

type Tab = "executive" | "technical" | "client_pack";

export function ScanReportTemplates({ scanId }: Props) {
  const [markdown, setMarkdown] = useState<{
    executive: string;
    technical: string;
    client_pack?: string | null;
  } | null>(null);
  const [tab, setTab] = useState<Tab>("executive");

  useEffect(() => {
    api.getScanReportMarkdown(scanId).then((d) => setMarkdown(d)).catch(() => setMarkdown(null));
  }, [scanId]);

  if (!markdown) return null;

  const text =
    tab === "executive"
      ? markdown.executive
      : tab === "technical"
        ? markdown.technical
        : markdown.client_pack || markdown.executive;

  async function download() {
    const blob = new Blob([text], { type: "text/markdown" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `webaudit-${scanId.slice(0, 8)}-${tab}.md`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="rounded-lg border border-border p-4 space-y-2 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium">Client pack / reports</p>
        <div className="flex flex-wrap gap-1">
          {(
            [
              ["executive", "Executive"],
              ["technical", "Technical"],
              ["client_pack", "Client pack"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setTab(id)}
              className={`text-xs px-2 py-1 rounded border ${
                tab === id ? "bg-primary text-primary-foreground" : "border-border"
              }`}
            >
              {label}
            </button>
          ))}
          <button
            type="button"
            onClick={download}
            className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-border hover:bg-muted"
          >
            <Download className="h-3 w-3" /> MD
          </button>
        </div>
      </div>
      <pre className="text-xs bg-muted p-3 rounded max-h-48 overflow-y-auto whitespace-pre-wrap">
        {text.slice(0, 4000)}
        {text.length > 4000 ? "\n…" : ""}
      </pre>
    </section>
  );
}
