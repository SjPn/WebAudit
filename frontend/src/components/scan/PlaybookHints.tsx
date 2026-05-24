"use client";

import { useMemo, useState } from "react";
import { BookOpen, ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";

export interface PlaybookCommand {
  source: string;
  tool: string;
  command: string;
}

interface Props {
  samples?: {
    curl?: PlaybookCommand[];
    ffuf?: PlaybookCommand[];
    sqlmap?: PlaybookCommand[];
  };
  count?: number;
  moduleFilter?: string | null;
}

export function PlaybookHints({ samples, count = 0, moduleFilter }: Props) {
  const [open, setOpen] = useState(false);

  const commands = useMemo(() => {
    if (!samples) return [];
    const all = [
      ...(samples.curl ?? []),
      ...(samples.ffuf ?? []),
      ...(samples.sqlmap ?? []),
    ];
    if (!moduleFilter) return all.slice(0, 8);
    const m = moduleFilter.toLowerCase();
    if (m.includes("fuzz") || m.includes("sqli")) {
      return [...(samples.sqlmap ?? []), ...(samples.curl ?? [])].slice(0, 6);
    }
    if (m.includes("dir") || m.includes("crawl")) {
      return (samples.ffuf ?? []).slice(0, 6);
    }
    return all.slice(0, 5);
  }, [samples, moduleFilter]);

  if (!count || !commands.length) return null;

  return (
    <div className="rounded-md border border-dashed border-primary/30 bg-primary/5 text-xs mb-3">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left"
      >
        <span className="flex items-center gap-1.5 text-primary">
          <BookOpen className="h-3.5 w-3.5" />
          HTB playbooks — curl/ffuf/sqlmap ({count} в базе)
        </span>
        <ChevronDown className={cn("h-3.5 w-3.5 transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <ul className="border-t border-primary/20 px-3 py-2 space-y-2 max-h-48 overflow-y-auto font-mono text-[10px]">
          {commands.map((c) => (
            <li key={c.command.slice(0, 60)}>
              <span className="text-primary/80">[{c.tool}]</span>{" "}
              <span className="text-muted-foreground">{c.source}</span>
              <pre className="whitespace-pre-wrap break-all mt-0.5 text-foreground">{c.command}</pre>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
