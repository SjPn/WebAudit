"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { FindingsTable } from "@/components/FindingsTable";
import { FindingDetailDialog } from "@/components/FindingDetailDialog";
import { PageHeader } from "@/components/ui/PageHeader";
import { Alert } from "@/components/ui/Alert";
import { api, type Finding } from "@/lib/api";

export default function GlobalFindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [severity, setSeverity] = useState("");

  const load = useCallback(async () => {
    setError(null);
    try {
      const data = await api.listGlobalFindings({ limit: 200, severity: severity || undefined });
      setFindings(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Не удалось загрузить находки");
    } finally {
      setLoading(false);
    }
  }, [severity]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  return (
    <div>
      <PageHeader
        title="Все находки"
        description="Сводка по всем сканам. Открой строку — план действий, triage, экспорт."
      />

      <div className="glass-card p-4 mb-6 flex flex-wrap gap-3 items-center">
        <select
          className="h-10 rounded-lg border border-border bg-muted/50 px-3 text-sm"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">Все severity</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <span className="text-xs text-muted-foreground">{findings.length} записей</span>
      </div>

      {error && <Alert variant="warning" className="mb-4">{error}</Alert>}

      {loading ? (
        <p className="text-sm text-muted-foreground py-12 text-center">Загрузка…</p>
      ) : (
        <FindingsTable
          findings={findings}
          onSelect={(f) => {
            setSelected(f);
            setDialogOpen(true);
          }}
          showScanLink
        />
      )}

      <FindingDetailDialog
        finding={selected}
        open={dialogOpen}
        onOpenChange={setDialogOpen}
      />
    </div>
  );
}
