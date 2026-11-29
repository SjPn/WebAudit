"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";

interface Props {
  scanId: string;
  onSelectFinding?: (findingId: string) => void;
}

export function AttackChainsPanel({ scanId, onSelectFinding }: Props) {
  const [chains, setChains] = useState<
    { name: string; narrative: string; steps: { finding_id?: string; title?: string; category?: string }[] }[]
  >([]);

  useEffect(() => {
    api.getScanAttackChains(scanId).then(setChains).catch(() => setChains([]));
  }, [scanId]);

  if (chains.length === 0) return null;

  return (
    <section className="rounded-lg border border-border p-4 space-y-3 text-sm mb-4">
      <p className="font-medium">Attack chains</p>
      {chains.map((chain, i) => (
        <div key={i} className="text-xs border border-border rounded p-2">
          <p className="font-semibold">{chain.name}</p>
          <p className="text-muted-foreground mb-2">{chain.narrative}</p>
          <ol className="list-decimal ml-4 space-y-1">
            {chain.steps.map((s, j) => (
              <li key={j}>
                {s.finding_id && onSelectFinding ? (
                  <button
                    type="button"
                    className="text-primary hover:underline text-left"
                    onClick={() => onSelectFinding(s.finding_id!)}
                  >
                    [{s.category}] {s.title}
                  </button>
                ) : (
                  <span>
                    [{s.category}] {s.title}
                  </span>
                )}
              </li>
            ))}
          </ol>
        </div>
      ))}
    </section>
  );
}
