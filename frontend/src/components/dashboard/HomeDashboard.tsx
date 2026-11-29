"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Plus,
  AlertTriangle,
  CheckCircle2,
  Loader2,
  ShieldAlert,
  ArrowRight,
  Building2,
} from "lucide-react";
import { ScanListItem } from "@/components/ScanListItem";
import { PageHeader } from "@/components/ui/PageHeader";
import { Button } from "@/components/ui/button";
import { Alert } from "@/components/ui/Alert";
import { api, type Finding, type Scan } from "@/lib/api";
import { categoryLabelRu, severityLabelRu } from "@/lib/vulnExplain";
import { cn } from "@/lib/utils";

export function HomeDashboard() {
  const [scans, setScans] = useState<Scan[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [s, f] = await Promise.all([
        api.listScans(),
        api.listGlobalFindings({ limit: 100 }),
      ]);
      setScans(s);
      setFindings(f);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Не удалось загрузить данные");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    const t = setInterval(() => void load(), 8000);
    return () => clearInterval(t);
  }, [load]);

  const stats = useMemo(() => {
    const running = scans.filter((s) => s.status === "running" || s.status === "pending").length;
    const failed = scans.filter((s) => s.status === "error").length;
    const completed = scans.filter((s) => s.status === "completed").length;
    const critical = findings.filter((f) => f.severity === "critical").length;
    const high = findings.filter((f) => f.severity === "high").length;
    return { running, failed, completed, critical, high, totalFindings: findings.length };
  }, [scans, findings]);

  const recent = scans.slice(0, 6);
  const topFindings = findings
    .filter((f) => f.severity === "critical" || f.severity === "high")
    .slice(0, 5);

  return (
    <div className="animate-fade-in space-y-8">
      <section className="relative overflow-hidden rounded-2xl border border-teal-200/70 bg-gradient-to-br from-white via-teal-50/40 to-cyan-50/50 p-6 sm:p-8 shadow-soft">
        <div className="absolute -right-10 -top-10 h-40 w-40 rounded-full bg-teal-400/10 blur-2xl" />
        <div className="relative flex flex-col sm:flex-row sm:items-end sm:justify-between gap-5">
          <div className="max-w-xl space-y-2">
            <p className="text-xs font-semibold uppercase tracking-[0.16em] text-teal-800/70">
              WEBAUDIT
            </p>
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-foreground">
              Проверка безопасности без хаоса
            </h1>
            <p className="text-sm sm:text-base text-muted-foreground leading-relaxed">
              Запустите скан, получите оценку и понятные шаги. Для владельца сайта — режим
              «Для бизнеса»; для аудитора — полный DAST.
            </p>
            <p className="text-xs text-muted-foreground">
              Первый раз?{" "}
              <Link href="/help" className="text-teal-800 font-medium hover:underline">
                Открыть инструкцию
              </Link>
            </p>
          </div>
          <div className="flex flex-wrap gap-2 shrink-0">
            <Button asChild variant="outline" className="gap-1.5 bg-white/80">
              <Link href="/smb">
                <Building2 className="h-4 w-4" /> Для бизнеса
              </Link>
            </Button>
            <Button asChild className="gap-1.5">
              <Link href="/scans/new">
                <Plus className="h-4 w-4" /> Новый скан
              </Link>
            </Button>
          </div>
        </div>
      </section>

      <PageHeader
        title="Панель"
        description="Сводка сканов и важных находок."
      />

      {error && <Alert variant="warning">{error}</Alert>}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <StatCard
          label="Активные сканы"
          value={stats.running}
          icon={<Loader2 className={cn("h-4 w-4", stats.running > 0 && "animate-spin")} />}
          tone="teal"
        />
        <StatCard
          label="Завершено"
          value={stats.completed}
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone="emerald"
        />
        <StatCard
          label="Критично / Высокий"
          value={`${stats.critical} / ${stats.high}`}
          icon={<ShieldAlert className="h-4 w-4" />}
          tone={stats.critical > 0 ? "rose" : "slate"}
        />
        <StatCard
          label="Сканов с ошибкой"
          value={stats.failed}
          icon={<AlertTriangle className="h-4 w-4" />}
          tone={stats.failed > 0 ? "amber" : "slate"}
        />
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold tracking-tight">Недавние сканы</h2>
            <Link
              href="/scans"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              Все <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
          {loading && recent.length === 0 ? (
            <EmptyPanel>Загрузка…</EmptyPanel>
          ) : recent.length === 0 ? (
            <EmptyPanel>
              Сканов пока нет.
              <Link href="/scans/new" className="mt-3 inline-flex text-primary font-medium hover:underline">
                Запустить первый →
              </Link>
            </EmptyPanel>
          ) : (
            <div className="grid gap-3">
              {recent.map((s) => (
                <ScanListItem key={s.id} scan={s} />
              ))}
            </div>
          )}
        </section>

        <section className="space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold tracking-tight">Важные находки</h2>
            <Link
              href="/findings"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              Все <ArrowRight className="h-3 w-3" />
            </Link>
          </div>
          {topFindings.length === 0 ? (
            <EmptyPanel>Критичных и высоких находок пока нет — хороший знак для старта.</EmptyPanel>
          ) : (
            <ul className="glass-card divide-y divide-border/70 overflow-hidden">
              {topFindings.map((f) => (
                <li key={f.id} className="p-3.5 text-sm hover:bg-muted/40 transition-colors">
                  <Link
                    href={`/scans/${f.scan_id}?tab=findings`}
                    className="font-medium hover:text-primary line-clamp-2"
                  >
                    {f.title}
                  </Link>
                  <p className="text-xs text-muted-foreground mt-1">
                    {severityLabelRu(f.severity)} · {categoryLabelRu(f.category)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

function EmptyPanel({ children }: { children: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-dashed border-border bg-card/60 px-6 py-10 text-center text-sm text-muted-foreground flex flex-col items-center">
      {children}
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
  tone,
}: {
  label: string;
  value: number | string;
  icon: React.ReactNode;
  tone: "teal" | "emerald" | "rose" | "amber" | "slate";
}) {
  const tones: Record<typeof tone, string> = {
    teal: "bg-teal-50 text-teal-700 border-teal-100",
    emerald: "bg-emerald-50 text-emerald-700 border-emerald-100",
    rose: "bg-rose-50 text-rose-700 border-rose-100",
    amber: "bg-amber-50 text-amber-800 border-amber-100",
    slate: "bg-slate-50 text-slate-600 border-slate-100",
  };
  return (
    <div className="glass-card p-4 flex items-start gap-3 hover:shadow-lift transition-shadow">
      <span className={cn("flex h-9 w-9 items-center justify-center rounded-lg border", tones[tone])}>
        {icon}
      </span>
      <div>
        <p className="text-2xl font-semibold tabular-nums tracking-tight">{value}</p>
        <p className="text-xs text-muted-foreground mt-0.5">{label}</p>
      </div>
    </div>
  );
}
