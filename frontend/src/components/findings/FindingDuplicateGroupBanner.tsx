"use client";

import { Layers } from "lucide-react";

export interface FindingDuplicateGroup {
  group_key: string;
  count: number;
  sibling_ids?: string[];
  urls?: string[];
  shared_fix_note?: string;
}

export function FindingDuplicateGroupBanner({ group }: { group: FindingDuplicateGroup }) {
  if (!group || group.count < 2) return null;
  return (
    <section className="rounded-lg border border-sky-500/40 bg-sky-500/10 p-3 space-y-2 text-sm">
      <div className="flex items-center gap-2 text-sky-200">
        <Layers className="h-4 w-4" />
        <p className="font-medium">Один фикс — {group.count} URL</p>
      </div>
      <p className="text-xs text-muted-foreground leading-relaxed">
        {group.shared_fix_note ||
          `Ещё ${(group.sibling_ids?.length ?? group.count - 1)} похожих находок в этом скане.`}
      </p>
      {(group.urls ?? []).length > 0 ? (
        <ul className="text-[10px] font-mono text-muted-foreground space-y-0.5 max-h-24 overflow-y-auto">
          {group.urls!.slice(0, 8).map((u, i) => (
            <li key={i} className="truncate">
              {u}
            </li>
          ))}
          {(group.urls?.length ?? 0) > 8 ? (
            <li className="text-sky-300">+{(group.urls?.length ?? 0) - 8} ещё</li>
          ) : null}
        </ul>
      ) : null}
    </section>
  );
}
