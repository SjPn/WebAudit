"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import type { Finding } from "@/lib/api";
import {
  cleanFindingTitle,
  FINDING_DISPLAY_GROUPS,
  findingDisplayGroup,
} from "@/lib/findingDisplay";
import { categoryLabelRu, severityLabelRu } from "@/lib/vulnExplain";
import { cn } from "@/lib/utils";
import { ChevronDown } from "lucide-react";

const SEV_STYLES: Record<string, string> = {
  critical: "sev-critical",
  high: "sev-high",
  medium: "sev-medium",
  low: "sev-low",
  info: "sev-info",
};

const SEV_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

interface Props {
  findings: Finding[];
  onSelect?: (f: Finding) => void;
  showScanLink?: boolean;
}

function FindingRow({
  f,
  onSelect,
  showScanLink,
}: {
  f: Finding;
  onSelect?: (f: Finding) => void;
  showScanLink?: boolean;
}) {
  return (
    <tr className="border-b border-border/50 hover:bg-accent/30">
      <td className="p-2">
        <span
          className={cn(
            "px-2 py-0.5 rounded border text-xs",
            SEV_STYLES[f.severity]
          )}
        >
          {severityLabelRu(f.severity)}
        </span>
      </td>
      <td className="p-2">
        <button
          type="button"
          className="font-medium text-left text-primary hover:underline"
          onClick={() => onSelect?.(f)}
        >
          {cleanFindingTitle(f.title)}
        </button>
      </td>
      <td className="p-2 text-muted-foreground text-xs sm:text-sm">
        {categoryLabelRu(f.category)}
      </td>
      {showScanLink && (
        <td className="p-2 font-mono text-xs">
          <Link href={`/scans/${f.scan_id}`} className="text-primary hover:underline">
            {f.scan_id.slice(0, 8)}…
          </Link>
        </td>
      )}
      <td className="p-2">{f.cvss_score?.toFixed(1) ?? "—"}</td>
    </tr>
  );
}

function GroupBlock({
  groupKey,
  items,
  onSelect,
  defaultOpen,
  showScanLink,
}: {
  groupKey: string;
  items: Finding[];
  onSelect?: (f: Finding) => void;
  defaultOpen: boolean;
  showScanLink?: boolean;
}) {
  const meta = FINDING_DISPLAY_GROUPS[groupKey];
  const [open, setOpen] = useState(defaultOpen);
  const topSev = items.reduce((best, f) => {
    const o = SEV_ORDER[f.severity] ?? 9;
    return o < best ? o : best;
  }, 9);

  return (
    <tbody className="border-b border-border/60">
      <tr className="bg-muted/25">
        <td colSpan={showScanLink ? 5 : 4} className="p-0">
          <button
            type="button"
            className="w-full flex items-center justify-between gap-2 px-3 py-2 text-left text-sm hover:bg-muted/40"
            onClick={() => setOpen((v) => !v)}
          >
            <span>
              <span
                className={cn(
                  "px-1.5 py-0.5 rounded border text-[10px] uppercase mr-2",
                  SEV_STYLES[
                    Object.keys(SEV_ORDER).find((k) => SEV_ORDER[k] === topSev) ?? "info"
                  ]
                )}
              >
                {meta.label}
              </span>
              <span className="text-muted-foreground">{items.length} находок</span>
            </span>
            <ChevronDown className={cn("h-4 w-4 shrink-0 transition-transform", open && "rotate-180")} />
          </button>
        </td>
      </tr>
      {open &&
        items
          .sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9))
          .map((f) => (
            <FindingRow key={f.id} f={f} onSelect={onSelect} showScanLink={showScanLink} />
          ))}
    </tbody>
  );
}

export function FindingsTable({ findings, onSelect, showScanLink }: Props) {
  const [filter, setFilter] = useState<string>("all");

  const filtered = useMemo(
    () => (filter === "all" ? findings : findings.filter((f) => f.severity === filter)),
    [findings, filter]
  );

  const { grouped, flat } = useMemo(() => {
    const buckets: Record<string, Finding[]> = {};
    const rest: Finding[] = [];
    for (const f of filtered) {
      const g = findingDisplayGroup(f.category);
      if (g) {
        buckets[g] = buckets[g] ?? [];
        buckets[g].push(f);
      } else {
        rest.push(f);
      }
    }
    rest.sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
    return { grouped: buckets, flat: rest };
  }, [filtered]);

  return (
    <div>
      <div className="flex gap-2 mb-4 flex-wrap">
        {(
          [
            ["all", "Все"],
            ["critical", "Критично"],
            ["high", "Высокий"],
            ["medium", "Средний"],
            ["low", "Низкий"],
            ["info", "Инфо"],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            onClick={() => setFilter(id)}
            className={cn(
              "px-3 py-1 rounded-full text-xs border",
              filter === id ? "bg-primary/20 border-primary" : "border-border"
            )}
          >
            {label}
          </button>
        ))}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-left text-muted-foreground">
              <th className="p-2">Критичность</th>
              <th className="p-2">Находка</th>
              <th className="p-2">Тип</th>
              {showScanLink && <th className="p-2">Скан</th>}
              <th className="p-2">CVSS</th>
            </tr>
          </thead>
          {Object.entries(grouped).map(([key, items]) => (
            <GroupBlock
              key={key}
              groupKey={key}
              items={items}
              onSelect={onSelect}
              defaultOpen={false}
              showScanLink={showScanLink}
            />
          ))}
          <tbody>
            {flat.map((f) => (
              <FindingRow key={f.id} f={f} onSelect={onSelect} showScanLink={showScanLink} />
            ))}
          </tbody>
        </table>
        {filtered.length === 0 && (
          <p className="text-center py-8 text-muted-foreground">Нет находок по фильтру</p>
        )}
      </div>
    </div>
  );
}
