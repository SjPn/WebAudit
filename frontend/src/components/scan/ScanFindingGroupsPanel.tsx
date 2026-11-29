"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { Layers } from "lucide-react";

export function ScanFindingGroupsPanel({ scanId }: { scanId: string }) {
  const [groups, setGroups] = useState<
    Awaited<ReturnType<typeof api.getScanFindingGroups>>
  >([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    api
      .getScanFindingGroups(scanId)
      .then((data) => {
        if (!cancelled) setGroups(data);
      })
      .catch(() => {
        if (!cancelled) setGroups([]);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId]);

  if (loading || groups.length === 0) return null;

  return (
    <section className="rounded-lg border border-sky-500/30 bg-sky-500/5 p-4 space-y-3 text-sm">
      <div className="flex items-center gap-2">
        <Layers className="h-4 w-4 text-sky-300" />
        <p className="font-medium text-sky-100">Группы находок (один фикс — несколько URL)</p>
      </div>
      <ul className="space-y-2 text-xs">
        {groups.slice(0, 8).map((g) => (
          <li key={g.group_key} className="rounded border border-border/60 bg-background/40 p-2">
            <p className="font-medium">
              [{g.category}] {g.title_pattern}{" "}
              <span className="text-sky-300">×{g.count}</span>
            </p>
            <p className="text-muted-foreground mt-1">{g.shared_fix_note}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}
