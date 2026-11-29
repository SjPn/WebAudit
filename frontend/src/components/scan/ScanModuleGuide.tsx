"use client";

import { useEffect, useState } from "react";
import { BookOpen, ChevronDown } from "lucide-react";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

interface ModuleGuideItem {
  module_id: string;
  goal?: string;
  why?: string;
  techniques?: string[];
  after_scan_ru?: string;
}

interface Props {
  scanId: string;
}

export function ScanModuleGuide({ scanId }: Props) {
  const [open, setOpen] = useState(false);
  const [modules, setModules] = useState<ModuleGuideItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getScanModuleGuide(scanId)
      .then((r) => setModules(r.modules ?? []))
      .catch((e) =>
        setError(e instanceof Error ? e.message : "Не удалось загрузить описание модулей")
      );
  }, [scanId]);

  if (error || modules.length === 0) return null;

  return (
    <div className="mb-3 rounded-md border border-border/50 bg-muted/20 text-xs">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left hover:bg-muted/40"
      >
        <span className="flex items-center gap-1.5 text-muted-foreground">
          <BookOpen className="h-3.5 w-3.5" />
          Что проверяли в этом скане ({modules.length})
        </span>
        <ChevronDown
          className={cn("h-3.5 w-3.5 shrink-0 transition-transform", open && "rotate-180")}
        />
      </button>
      {open && (
        <div className="space-y-3 border-t border-border/50 px-3 py-2 max-h-80 overflow-y-auto">
          {modules.map((m) => (
            <div key={m.module_id} className="rounded border border-border/40 p-2">
              <p className="font-semibold text-foreground capitalize">
                {m.module_id.replace(/_/g, " ")}
              </p>
              {m.goal ? <p className="mt-1 text-muted-foreground">{m.goal}</p> : null}
              {m.why ? (
                <p className="mt-0.5 text-[11px] text-muted-foreground/90">
                  <span className="text-foreground/70">Зачем: </span>
                  {m.why}
                </p>
              ) : null}
              {m.techniques && m.techniques.length > 0 ? (
                <ul className="mt-1 list-disc ml-4 text-[11px] text-muted-foreground">
                  {m.techniques.map((t) => (
                    <li key={t}>{t}</li>
                  ))}
                </ul>
              ) : null}
              {m.after_scan_ru ? (
                <p className="mt-1.5 text-[11px] text-teal-800/80 border-t border-border/50 pt-1.5">
                  После скана: {m.after_scan_ru}
                </p>
              ) : null}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
