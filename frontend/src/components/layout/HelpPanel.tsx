"use client";

import { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { BookOpen, HelpCircle, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useUiMode } from "@/lib/uiMode";
import { HELP_GLOSSARY, helpSectionsFor, type HelpSection } from "@/lib/helpContent";
import { cn } from "@/lib/utils";

function SectionBlock({ section, open, onToggle }: { section: HelpSection; open: boolean; onToggle: () => void }) {
  return (
    <div className="border border-border/80 rounded-xl overflow-hidden bg-card">
      <button
        type="button"
        onClick={onToggle}
        className="w-full flex items-center justify-between gap-2 px-3.5 py-3 text-left text-sm font-medium hover:bg-muted/50"
        aria-expanded={open}
      >
        <span>{section.title}</span>
        <span className="text-muted-foreground text-xs">{open ? "−" : "+"}</span>
      </button>
      {open ? (
        <div className="px-3.5 pb-3.5 space-y-2 border-t border-border/60 pt-3 text-xs text-muted-foreground leading-relaxed">
          {section.body.map((p, i) =>
            p ? <p key={i}>{p}</p> : <div key={i} className="h-1" />
          )}
          {section.id === "glossary" ? (
            <dl className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {HELP_GLOSSARY.map((g) => (
                <div key={g.term} className="rounded-lg bg-muted/40 border border-border/60 px-2.5 py-2">
                  <dt className="font-semibold text-foreground font-mono text-[11px]">{g.term}</dt>
                  <dd className="mt-0.5 leading-relaxed">{g.plain}</dd>
                </div>
              ))}
            </dl>
          ) : null}
          {section.steps?.length ? (
            <ol className="list-decimal pl-4 space-y-1 text-foreground/90">
              {section.steps.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ol>
          ) : null}
          {section.tips?.length ? (
            <ul className="rounded-lg bg-teal-50 border border-teal-100 px-3 py-2 space-y-1 text-teal-900/90">
              {section.tips.map((t, i) => (
                <li key={i}>• {t}</li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

export function HelpPanel() {
  const { mode, isOwner } = useUiMode();
  const [open, setOpen] = useState(false);
  const [activeId, setActiveId] = useState<string | null>("first-owner");
  const sections = useMemo(() => helpSectionsFor(mode), [mode]);

  useEffect(() => {
    setActiveId(isOwner ? "first-owner" : "first-specialist");
  }, [isOwner]);

  useEffect(() => {
    if (!open) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setOpen(false);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <>
      <Button
        variant="outline"
        size="sm"
        className="fixed bottom-6 right-6 z-40 gap-1.5 shadow-lift bg-card"
        onClick={() => setOpen(true)}
        aria-haspopup="dialog"
      >
        <HelpCircle className="h-4 w-4" /> Помощь
      </Button>

      {open ? (
        <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label="Справка">
          <button
            type="button"
            className="absolute inset-0 bg-slate-900/35 backdrop-blur-[1px]"
            aria-label="Закрыть справку"
            onClick={() => setOpen(false)}
          />
          <aside
            className={cn(
              "relative z-10 flex h-full w-full max-w-md flex-col border-l border-border bg-background shadow-lift animate-fade-in"
            )}
          >
            <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4 bg-card">
              <div>
                <p className="font-semibold text-base">Справка WEBAUDIT</p>
                <p className="text-xs text-muted-foreground mt-0.5">
                  Режим: {isOwner ? "Владелец" : "Специалист"} · подробная инструкция внутри
                </p>
              </div>
              <button
                type="button"
                onClick={() => setOpen(false)}
                className="rounded-lg p-1.5 text-muted-foreground hover:bg-muted hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 overflow-y-auto px-5 py-4 space-y-2.5">
              <div className="rounded-xl border border-teal-200 bg-teal-50/80 p-3 text-xs text-teal-950 space-y-1.5">
                <p className="font-medium">С чего начать</p>
                <p>
                  {isOwner
                    ? "«Для бизнеса» → URL → проверка → оценка и 3 шага."
                    : "Новый скан → Полный аудит → Журнал и находки → PDF."}
                </p>
                <Link
                  href="/help"
                  className="inline-flex items-center gap-1.5 font-medium text-teal-800 hover:underline pt-1"
                  onClick={() => setOpen(false)}
                >
                  <BookOpen className="h-3.5 w-3.5" />
                  Открыть полную инструкцию
                </Link>
              </div>

              {sections.map((s) => (
                <SectionBlock
                  key={s.id}
                  section={s}
                  open={activeId === s.id}
                  onToggle={() => setActiveId((cur) => (cur === s.id ? null : s.id))}
                />
              ))}
            </div>

            <div className="border-t border-border px-5 py-3 bg-card flex gap-2">
              <Button asChild variant="outline" size="sm" className="flex-1" onClick={() => setOpen(false)}>
                <Link href="/help">Вся инструкция</Link>
              </Button>
              <Button size="sm" className="flex-1" onClick={() => setOpen(false)}>
                Понятно
              </Button>
            </div>
          </aside>
        </div>
      ) : null}
    </>
  );
}
