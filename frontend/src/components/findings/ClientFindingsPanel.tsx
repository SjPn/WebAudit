"use client";

import type { Finding } from "@/lib/api";
import { FindingsTable } from "@/components/FindingsTable";
import { CollapsibleSection } from "@/components/ui/CollapsibleSection";

export function ClientFindingsPanel({
  findings,
  onSelect,
}: {
  findings: Finding[];
  onSelect: (f: Finding) => void;
}) {
  const clientFindings = findings.filter(
    (f) =>
      (f.severity === "critical" || f.severity === "high") &&
      f.category !== "false-positive" &&
      String(f.triage_status || "open").toLowerCase() !== "false_positive"
  );

  if (clientFindings.length === 0) {
    return null;
  }

  return (
    <CollapsibleSection title="Сначала это (критично / высокий)" defaultOpen={true}>
      <p className="text-xs text-muted-foreground mb-3">
        Главное для владельца и заказчика — кликните строку: что это, доказательство, что сделать.
      </p>
      <FindingsTable findings={clientFindings} onSelect={onSelect} />
    </CollapsibleSection>
  );
}
