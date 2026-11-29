"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";

export function ThreatModelPanel() {
  const [open, setOpen] = useState(false);
  const [data, setData] = useState<{
    title: string;
    note_ru?: string;
    sections: { id?: string; area?: string; items?: string[] }[];
  } | null>(null);

  useEffect(() => {
    if (!open || data) return;
    api.getThreatModel().then(setData).catch(() => setData(null));
  }, [open, data]);

  return (
    <section className="rounded-lg border border-border p-4 text-sm space-y-2">
      <button
        type="button"
        className="font-medium hover:underline"
        onClick={() => setOpen((v) => !v)}
      >
        Threat model / crypto checklist {open ? "▾" : "▸"}
      </button>
      {open && data ? (
        <div className="space-y-3">
          {data.note_ru ? (
            <p className="text-xs text-muted-foreground">{data.note_ru}</p>
          ) : null}
          {data.sections.map((s) => (
            <div key={s.id || s.area}>
              <p className="text-xs font-semibold">{s.area}</p>
              <ul className="text-xs text-muted-foreground mt-1 space-y-0.5">
                {(s.items || []).map((item, i) => (
                  <li key={i}>□ {item}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      ) : null}
    </section>
  );
}
