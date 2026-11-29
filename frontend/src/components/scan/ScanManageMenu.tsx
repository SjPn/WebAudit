"use client";

import { useState } from "react";
import { Eye, EyeOff, Trash2, FileX, RotateCcw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { api, type ReportFileInfo, type Scan } from "@/lib/api";

interface Props {
  scan: Scan;
  reports?: ReportFileInfo[];
  onUpdated?: () => void;
  compact?: boolean;
}

export function ScanManageMenu({ scan, reports = [], onUpdated, compact }: Props) {
  const [busy, setBusy] = useState(false);

  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true);
    try {
      await fn();
      onUpdated?.();
    } finally {
      setBusy(false);
    }
  };

  const size = compact ? "sm" : "sm";

  return (
    <div className="flex flex-wrap gap-2 items-center">
      <Button
        variant="outline"
        size={size}
        disabled={busy}
        className="gap-1.5"
        onClick={() => run(() => api.updateScan(scan.id, { hidden: !scan.hidden }))}
      >
        {scan.hidden ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
        {scan.hidden ? "Показать" : "Скрыть"}
      </Button>

      {scan.deleted_at ? (
        <Button
          variant="outline"
          size={size}
          disabled={busy}
          className="gap-1.5"
          onClick={() => run(() => api.restoreScan(scan.id))}
        >
          <RotateCcw className="h-3.5 w-3.5" /> Восстановить
        </Button>
      ) : (
        <Button
          variant="outline"
          size={size}
          disabled={busy}
          className="gap-1.5"
          onClick={() => {
            if (!confirm("Удалить скан из списка? (можно восстановить)")) return;
            run(() => api.deleteScan(scan.id));
          }}
        >
          <Trash2 className="h-3.5 w-3.5" /> Удалить
        </Button>
      )}

      <Button
        variant="destructive"
        size={size}
        disabled={busy}
        className="gap-1.5"
        onClick={() => {
          if (
            !confirm(
              "Удалить скан навсегда вместе с PDF? Findings и события будут стёрты."
            )
          )
            return;
          run(async () => {
            await api.purgeScan(scan.id);
            window.location.href = "/";
          });
        }}
      >
        <Trash2 className="h-3.5 w-3.5" /> Навсегда
      </Button>

      {reports.map((r) => (
        <Button
          key={r.filename}
          variant="ghost"
          size={size}
          disabled={busy}
          className="gap-1.5 text-muted-foreground"
          onClick={() => {
            if (!confirm(`Удалить отчёт ${r.filename}?`)) return;
            run(() => api.deleteScanReport(scan.id, r.format));
          }}
        >
          <FileX className="h-3.5 w-3.5" />
          PDF {(r.size_bytes / 1024).toFixed(0)} KB
        </Button>
      ))}
    </div>
  );
}
