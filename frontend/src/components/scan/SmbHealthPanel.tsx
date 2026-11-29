"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { api, type SmbHealth } from "@/lib/api";

export function SmbHealthPanel({ scanId, targetId }: { scanId: string; targetId?: string }) {
  const [health, setHealth] = useState<SmbHealth | null>(null);

  useEffect(() => {
    api.getSmbHealth(scanId, true).then(setHealth).catch(() => setHealth(null));
  }, [scanId]);

  if (!health) return null;

  return (
    <section className="rounded-lg border border-border p-4 space-y-2 text-sm">
      <div className="flex items-center justify-between gap-2">
        <p className="font-medium">Для бизнеса · Health</p>
        <Link href={`/smb?scan=${scanId}`} className="text-xs text-primary underline">
          Открыть вкладку
        </Link>
      </div>
      <p className="text-2xl font-bold tabular-nums">
        {health.health_score}
        <span className="text-sm font-normal text-muted-foreground ml-2">
          риск {health.risk_ru}
          {health.protected_enough ? " · условно защищён" : ""}
        </span>
      </p>
      <p className="text-xs text-muted-foreground line-clamp-3">{health.verdict_ru}</p>
      <ol className="text-xs space-y-1 list-decimal pl-4">
        {(health.top_actions || []).slice(0, 3).map((a, i) => (
          <li key={i}>{a.title_ru}</li>
        ))}
      </ol>
      {targetId ? (
        <button
          type="button"
          className="text-xs underline text-muted-foreground"
          onClick={() => void api.createSmbMonitor({ target_id: targetId, interval_hours: 168 })}
        >
          Включить weekly monitor
        </button>
      ) : null}
    </section>
  );
}
