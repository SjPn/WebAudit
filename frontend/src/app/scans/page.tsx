"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Plus, RefreshCw } from "lucide-react";
import { ScanListItem } from "@/components/ScanListItem";
import { ScanManageMenu } from "@/components/scan/ScanManageMenu";
import { PageHeader } from "@/components/ui/PageHeader";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/Alert";
import { api, type Scan } from "@/lib/api";

const STATUS_FILTERS = [
  { value: "", label: "Все" },
  { value: "running", label: "В работе" },
  { value: "completed", label: "Завершённые" },
  { value: "failed", label: "Ошибка" },
  { value: "stopped", label: "Остановлен" },
] as const;

export default function ScansPage() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState("");
  const [showHidden, setShowHidden] = useState(false);
  const [showDeleted, setShowDeleted] = useState(false);

  const load = useCallback(() => {
    setError(null);
    return api
      .listScans({ show_hidden: showHidden, show_deleted: showDeleted })
      .then(setScans)
      .catch((e) => setError(e instanceof Error ? e.message : "Не удалось загрузить сканы"))
      .finally(() => setLoading(false));
  }, [showHidden, showDeleted]);

  useEffect(() => {
    setLoading(true);
    void load();
    const t = setInterval(() => void load(), 5000);
    return () => clearInterval(t);
  }, [load]);

  const filtered = useMemo(() => {
    if (!statusFilter) return scans;
    return scans.filter((s) => s.status === statusFilter);
  }, [scans, statusFilter]);

  const runningCount = scans.filter(
    (s) => s.status === "running" || s.status === "pending"
  ).length;

  return (
    <div>
      <PageHeader
        title="Сканы"
        description="Все запущенные и завершённые проверки. Открой скан — findings, Live, PDF. Управление: скрыть, удалить, восстановить."
        action={
          <Button asChild size="sm" className="gap-1.5">
            <Link href="/scans/new" className="gap-1.5">
              <Plus className="h-4 w-4" /> Новый скан
            </Link>
          </Button>
        }
      />

      <div className="glass-card p-4 mb-6 flex flex-wrap gap-3 items-center">
        <select
          className="h-10 rounded-lg border border-border bg-muted/50 px-3 text-sm focus-ring"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
        >
          {STATUS_FILTERS.map((f) => (
            <option key={f.value || "all"} value={f.value}>
              {f.label}
            </option>
          ))}
        </select>
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            className="rounded border-border"
            checked={showHidden}
            onChange={(e) => setShowHidden(e.target.checked)}
          />
          Скрытые
        </label>
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            className="rounded border-border"
            checked={showDeleted}
            onChange={(e) => setShowDeleted(e.target.checked)}
          />
          Удалённые
        </label>
        <Button variant="outline" size="sm" className="gap-1.5" onClick={() => void load()}>
          <RefreshCw className="h-3.5 w-3.5" /> Обновить
        </Button>
        {runningCount > 0 && (
          <span className="text-xs text-primary ml-auto">{runningCount} активных</span>
        )}
      </div>

      {error && (
        <Alert variant="warning" className="mb-4">
          {error}
        </Alert>
      )}

      {loading && scans.length === 0 ? (
        <p className="text-sm text-muted-foreground py-12 text-center">Загрузка…</p>
      ) : filtered.length === 0 ? (
        <div className="glass-card p-12 text-center text-sm text-muted-foreground">
          {scans.length === 0 ? (
            <>
              Сканов пока нет.{" "}
              <Link href="/scans/new" className="text-primary hover:underline">
                Запустить первый скан
              </Link>
            </>
          ) : (
            "Нет сканов с выбранным фильтром."
          )}
        </div>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {filtered.map((scan) => (
            <div key={scan.id} className="flex flex-col gap-2">
              <ScanListItem scan={scan} />
              <ScanManageMenu scan={scan} onUpdated={load} compact />
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
