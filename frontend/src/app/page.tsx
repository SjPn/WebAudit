"use client";

import { useEffect, useState } from "react";
import { NewScanForm } from "@/components/scan/NewScanForm";
import { ScanListItem } from "@/components/ScanListItem";
import { PageHeader } from "@/components/ui/PageHeader";
import { api, type Scan } from "@/lib/api";

export default function DashboardPage() {
  const [scans, setScans] = useState<Scan[]>([]);

  useEffect(() => {
    const load = () => api.listScans().then(setScans).catch(() => {});
    load();
    const t = setInterval(load, 5000);
    return () => clearInterval(t);
  }, []);

  const running = scans.filter((s) => s.status === "running" || s.status === "pending");

  return (
    <div>
      <PageHeader
        title="New security scan"
        description="URL цели → пресет или ручная настройка → прогресс, findings, отчёты. На вкладке Threats наведи на тип атаки — пояснение."
      />

      <div className="grid xl:grid-cols-5 gap-8 items-start">
        <div className="xl:col-span-3 animate-fade-in">
          <NewScanForm />
        </div>

        <aside className="xl:col-span-2 space-y-4 xl:sticky xl:top-24">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold">Recent scans</h2>
            {running.length > 0 && (
              <span className="text-xs text-primary animate-pulse-soft">
                {running.length} active
              </span>
            )}
          </div>
          {scans.length === 0 ? (
            <div className="glass-card p-8 text-center text-sm text-muted-foreground">
              No scans yet. Start your first assessment on the left.
            </div>
          ) : (
            <div className="space-y-3">
              {scans.slice(0, 8).map((s) => (
                <ScanListItem key={s.id} scan={s} />
              ))}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
