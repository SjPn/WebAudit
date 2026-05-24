"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { FindingsTable } from "@/components/FindingsTable";
import { FindingDetailDialog } from "@/components/FindingDetailDialog";
import { PageHeader } from "@/components/ui/PageHeader";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, type Finding } from "@/lib/api";

export default function GlobalFindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [severity, setSeverity] = useState("");
  const [confirmedOnly, setConfirmedOnly] = useState(false);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(true);

  const load = () => {
    setLoading(true);
    api
      .listGlobalFindings({
        severity: severity || undefined,
        confirmed_only: confirmedOnly,
        limit: 100,
      })
      .then(setFindings)
      .catch(() => setFindings([]))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    load();
  }, [severity, confirmedOnly]);

  return (
    <div>
      <PageHeader
        title="All findings"
        description="Уязвимости по всем сканам. Клик по строке — детали, MITRE/OWASP. Фильтр confirmed — только проверенные."
      />

      <div className="glass-card p-4 mb-6 flex flex-wrap gap-3 items-center">
        <select
          className="h-11 rounded-lg border border-border bg-muted/50 px-3 text-sm focus-ring"
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <label className="flex items-center gap-2 text-sm cursor-pointer px-2">
          <input
            type="checkbox"
            className="rounded"
            checked={confirmedOnly}
            onChange={(e) => setConfirmedOnly(e.target.checked)}
          />
          Verified only
        </label>
        <Button variant="outline" size="sm" onClick={load}>
          Refresh
        </Button>
        <Input className="max-w-xs ml-auto hidden md:block" placeholder="Search in table…" disabled />
      </div>

      <div>
        {loading ? (
          <p className="text-sm text-muted-foreground py-12 text-center">Loading findings…</p>
        ) : findings.length === 0 ? (
          <div className="glass-card p-12 text-center text-muted-foreground text-sm">
            No findings match your filters. Run a scan from the{" "}
            <Link href="/" className="text-primary hover:underline">
              dashboard
            </Link>
            .
          </div>
        ) : (
          <FindingsTable
            findings={findings}
            onSelect={(f) => {
              setSelected(f);
              setOpen(true);
            }}
          />
        )}
      </div>

      <FindingDetailDialog finding={selected} open={open} onOpenChange={setOpen} />

      {selected && (
        <p className="mt-4 text-sm">
          <Link href={`/scans/${selected.scan_id}`} className="text-primary hover:underline">
            Open scan {selected.scan_id.slice(0, 8)}… →
          </Link>
        </p>
      )}
    </div>
  );
}
