"use client";

import { useEffect, useMemo, useState } from "react";
import type { ScanEvent } from "@/lib/api";
import { LiveFeed } from "@/components/LiveFeed";
import { ScanEventDetailContent } from "@/components/scan/ScanEventDetailContent";
import {
  getEventModule,
  groupEventsByModule,
  moduleLabel,
  verdictOf,
} from "@/lib/scanActivity";
import { cn } from "@/lib/utils";
import { Filter } from "lucide-react";
import { PlaybookHints } from "@/components/scan/PlaybookHints";
import type { ScanOptions } from "@/lib/api";

const ATTACK_TYPE_FILTERS = [
  { id: "stored", label: "stored", match: /stored|blind_xss_form|xss_s/i },
  { id: "dom", label: "dom", match: /dom.?xss|client_sink/i },
  { id: "idor", label: "idor", match: /idor|bola|authz|vertical/i },
  { id: "race", label: "race", match: /race|toctou|playbook/i },
  { id: "login", label: "login", match: /login_|credential|lockout|auth-bypass/i },
  { id: "sqli", label: "sqli", match: /sqli|second_order/i },
] as const;

function eventAttackBlob(ev: ScanEvent): string {
  const d = (ev.detail || {}) as Record<string, unknown>;
  const result = (d.result || {}) as Record<string, unknown>;
  const evidence = (d.evidence || result.evidence || {}) as Record<string, unknown>;
  return [
    evidence.attack_type,
    d.attack_type,
    result.attack_type,
    ev.message,
    d.module,
    d.step,
  ]
    .filter(Boolean)
    .join(" ");
}

interface Props {
  events: ScanEvent[];
  initialModule?: string | null;
  initialEventId?: string | null;
  playbooks?: ScanOptions["playbooks"];
}

export function ScanActivityPanel({ events, initialModule, initialEventId, playbooks }: Props) {
  const [moduleFilter, setModuleFilter] = useState<string | null>(initialModule ?? null);
  const [attackFilter, setAttackFilter] = useState<string | null>(null);

  useEffect(() => {
    if (initialModule) setModuleFilter(initialModule);
  }, [initialModule]);

  const [selected, setSelected] = useState<ScanEvent | null>(() => {
    if (!initialEventId) return null;
    return events.find((e) => e.id === initialEventId) ?? null;
  });

  useEffect(() => {
    if (initialEventId) {
      const ev = events.find((e) => e.id === initialEventId);
      if (ev) setSelected(ev);
    }
  }, [initialEventId, events]);

  const grouped = useMemo(() => groupEventsByModule(events), [events]);
  const modules = useMemo(
    () => Object.keys(grouped).sort((a, b) => grouped[b].length - grouped[a].length),
    [grouped]
  );

  const filtered = useMemo(() => {
    let list = events;
    if (moduleFilter) {
      list = list.filter((e) => getEventModule(e) === moduleFilter);
    }
    if (attackFilter) {
      const rule = ATTACK_TYPE_FILTERS.find((x) => x.id === attackFilter);
      if (rule) {
        list = list.filter((e) => rule.match.test(eventAttackBlob(e)));
      }
    }
    return list;
  }, [events, moduleFilter, attackFilter]);

  const stats = useMemo(() => {
    let vuln = 0;
    let secure = 0;
    for (const e of filtered) {
      const v = verdictOf(e);
      if (v === "vulnerable") vuln++;
      if (v === "secure") secure++;
    }
    return { vuln, secure, total: filtered.length };
  }, [filtered]);

  const onSelect = (ev: ScanEvent) => {
    setSelected(ev);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      url.searchParams.set("event", ev.id);
      window.history.replaceState({}, "", url.toString());
    }
  };

  return (
    <div className="space-y-4 w-full">
      <PlaybookHints
        samples={playbooks?.samples}
        count={playbooks?.count}
        moduleFilter={moduleFilter}
      />
      <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
        <Filter className="h-4 w-4 shrink-0" />
        <span>
          <strong className="text-foreground">{stats.total}</strong> событий
          {stats.vuln > 0 && (
            <span className="text-red-400 ml-2">{stats.vuln} проблем</span>
          )}
          {stats.secure > 0 && (
            <span className="text-green-400 ml-2">{stats.secure} OK</span>
          )}
        </span>
        <button
          type="button"
          className={cn(
            "px-3 py-1 rounded-md border text-sm",
            !moduleFilter ? "border-primary text-primary bg-primary/5" : "border-border"
          )}
          onClick={() => setModuleFilter(null)}
        >
          Все модули
        </button>
        <span className="text-muted-foreground mx-1">|</span>
        <span className="text-xs uppercase tracking-wide">attack_type</span>
        <button
          type="button"
          className={cn(
            "px-2 py-1 rounded-md border text-xs",
            !attackFilter ? "border-primary text-primary bg-primary/5" : "border-border"
          )}
          onClick={() => setAttackFilter(null)}
        >
          все
        </button>
        {ATTACK_TYPE_FILTERS.map((f) => (
          <button
            key={f.id}
            type="button"
            className={cn(
              "px-2 py-1 rounded-md border text-xs",
              attackFilter === f.id
                ? "border-primary text-primary bg-primary/5"
                : "border-border"
            )}
            onClick={() => setAttackFilter(attackFilter === f.id ? null : f.id)}
          >
            {f.label}
          </button>
        ))}
      </div>

      {/* Журнал событий — на всю ширину */}
      <div className="w-full border border-border/50 rounded-lg p-4 bg-background/50 min-h-[min(50vh,560px)]">
        <p className="text-sm text-muted-foreground mb-3">
          Клик по событию — ниже откроется полный разбор (команда, ответ, анализ).
        </p>
        <LiveFeed
          events={filtered}
          onSelect={onSelect}
          selectedId={selected?.id}
          className="max-h-[min(48vh,520px)]"
        />
      </div>

      {/* Фильтр по модулям — отдельно снизу */}
      <div className="w-full border border-border/50 rounded-lg p-4 bg-muted/10">
        <p className="text-sm font-medium text-foreground mb-3">Фильтр по модулю</p>
        {modules.length === 0 ? (
          <p className="text-sm text-muted-foreground">События появятся во время скана.</p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {modules.map((mod) => {
              const list = grouped[mod];
              const vuln = list.filter((e) => verdictOf(e) === "vulnerable").length;
              const active = moduleFilter === mod;
              return (
                <button
                  key={mod}
                  type="button"
                  onClick={() => setModuleFilter(active ? null : mod)}
                  className={cn(
                    "rounded-lg border px-4 py-2.5 text-sm transition-colors inline-flex items-center gap-2",
                    active
                      ? "border-primary bg-primary/10 text-primary"
                      : "border-border/60 hover:border-primary/40 bg-background/50"
                  )}
                >
                  <span className="font-medium">{moduleLabel(mod)}</span>
                  <span className="text-muted-foreground tabular-nums">
                    {list.length}
                    {vuln > 0 && <span className="text-red-400 ml-1">· {vuln}</span>}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Детали выбранного события — снизу, на всю ширину */}
      {selected && (
        <div className="w-full border border-primary/40 rounded-lg p-5 bg-muted/10 min-h-[200px]">
          <ScanEventDetailContent
            event={selected}
            allEvents={events}
            onEventUpdate={(ev) => setSelected(ev)}
          />
        </div>
      )}
    </div>
  );
}
