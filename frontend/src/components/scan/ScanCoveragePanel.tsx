"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";

interface Props {
  scanId: string;
}

export function ScanCoveragePanel({ scanId }: Props) {
  const [data, setData] = useState<{
    score: number;
    summary?: string;
    gaps?: { id?: string; message?: string; label?: string; hint?: string }[];
    checked?: { id?: string; message?: string; label?: string }[];
    assurance?: { stamp_ru?: string; clean_bill_of_health?: boolean };
    client_sleep_ok?: boolean;
  } | null>(null);

  useEffect(() => {
    api.getScanCoverage(scanId).then(setData).catch(() => setData(null));
  }, [scanId]);

  if (!data) return null;

  return (
    <section className="rounded-lg border border-border p-4 space-y-2 text-sm">
      <div className="flex items-center justify-between gap-2">
        <p className="font-medium">Coverage score</p>
        <span className="tabular-nums font-semibold">{data.score}/100</span>
      </div>
      {data.summary ? <p className="text-xs text-muted-foreground">{data.summary}</p> : null}
      {data.assurance?.stamp_ru ? (
        <p className="text-xs text-amber-200/90">{data.assurance.stamp_ru}</p>
      ) : (
        <p className="text-xs text-muted-foreground">
          client_sleep_ok: нет — DAST не выдаёт «чистый билл» здоровья сам по себе.
        </p>
      )}
      {(data.gaps?.length ?? 0) > 0 ? (
        <div>
          <p className="text-xs font-medium text-amber-300 mb-1">Не проверяли / gaps</p>
          <ul className="text-xs space-y-1 text-muted-foreground">
            {data.gaps!.slice(0, 8).map((g, i) => (
              <li key={i}>• {g.hint || g.message || g.label || g.id}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}
