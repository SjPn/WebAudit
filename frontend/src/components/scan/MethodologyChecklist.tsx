"use client";

import { useMemo, useState } from "react";
import { ChevronDown, ListChecks } from "lucide-react";
import { cn } from "@/lib/utils";

export interface ChecklistSection {
  title: string;
  items: string[];
}

interface Props {
  sections: ChecklistSection[];
  phase?: string | null;
  defaultOpen?: boolean;
}

export function MethodologyChecklist({ sections, phase, defaultOpen = false }: Props) {
  const [open, setOpen] = useState(defaultOpen);

  const filtered = useMemo(() => {
    if (!phase) return sections;
    const p = phase.toLowerCase().replace(/_/g, " ");
    if (p.includes("fuzz") || p.includes("active") || p.includes("verify")) {
      return sections.filter((s) => {
        const t = s.title.toLowerCase();
        return (
          t.includes("input") ||
          t.includes("authentication") ||
          t.includes("session") ||
          t.includes("profile")
        );
      });
    }
    if (p.includes("crawl") || p.includes("dir") || p.includes("secret") || p.includes("recon")) {
      return sections.filter((s) => s.title.toLowerCase().includes("small scope"));
    }
    return sections.slice(0, 2);
  }, [sections, phase]);

  if (!sections.length) return null;

  const total = filtered.reduce((n, s) => n + s.items.length, 0);

  return (
    <div className="rounded-md border border-border/50 bg-muted/15 text-xs mb-3">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left hover:bg-muted/40"
      >
        <span className="flex items-center gap-1.5 font-medium text-foreground">
          <ListChecks className="h-3.5 w-3.5" />
          Ручной чеклист (после автоматики)
          <span className="text-muted-foreground font-normal">— {total} пунктов</span>
        </span>
        <ChevronDown className={cn("h-3.5 w-3.5 shrink-0 transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <div className="max-h-64 overflow-y-auto border-t border-border/50 px-3 py-2 space-y-3">
          {filtered.map((sec) => (
            <div key={sec.title}>
              <p className="font-medium text-foreground mb-1">{sec.title}</p>
              <ul className="list-disc list-inside space-y-0.5 text-muted-foreground">
                {sec.items.map((item) => (
                  <li key={item.slice(0, 80)}>{item}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
