"use client";

import Link from "next/link";
import { FileDown, ListChecks } from "lucide-react";
import { Button } from "@/components/ui/button";
import { StatusBadge } from "@/components/StatusBadge";
import { ScoreRing } from "@/components/ui/ScoreRing";
import { api, type Scan, type SmbHealth } from "@/lib/api";
import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

const PHASE_RU: Record<string, { label: string; tip: string }> = {
  pending: { label: "В очереди", tip: "Скан ждёт слот — обычно секунды." },
  recon: {
    label: "Разведка поверхности",
    tip: "Собираем DNS, технологии и очевидные точки входа.",
  },
  crawl: {
    label: "Обход страниц и форм",
    tip: "Ищем ссылки, формы и API, которые потом проверим.",
  },
  security: {
    label: "Заголовки и политика",
    tip: "Сверяем HTTPS, CSP, cookies и другие «ремни безопасности».",
  },
  active: {
    label: "Активные проверки",
    tip: "Безопасные маркеры XSS/SQLi/LFI и похожих классов.",
  },
  fuzz: {
    label: "Проверка параметров",
    tip: "Перебираем значения в параметрах — ищем аномалии.",
  },
  verify: {
    label: "Подтверждение находок",
    tip: "Отсекаем шум: оставляем то, что реально воспроизводится.",
  },
  browser: {
    label: "Браузер (DOM/SPA)",
    tip: "Проверяем то, что видно только после JS в реальном браузере.",
  },
  credential_brute: {
    label: "Слабые пароли",
    tip: "Пробуем короткий список типичных пар логин/пароль (не полный брут).",
  },
  secrets: {
    label: "Поиск секретов",
    tip: "Ищем ключи и токены в HTML/JS и ответах.",
  },
  dir_discovery: {
    label: "Поиск скрытых путей",
    tip: "Словарь админок и служебных URL.",
  },
  complete: { label: "Готово", tip: "Можно смотреть находки и PDF." },
};

function humanProgress(scan: Scan | null): { label: string; tip: string } {
  if (!scan) return { label: "", tip: "" };
  if (scan.status === "completed") return { label: "Проверка завершена", tip: "" };
  if (scan.status === "error") return { label: "Скан остановился с ошибкой", tip: "" };
  if (scan.status === "stopped") return { label: "Остановлено вручную", tip: "" };
  if (scan.status === "paused") return { label: "На паузе", tip: "Можно продолжить кнопкой «Продолжить»." };
  const phase = (scan.current_phase || "").toLowerCase();
  const meta = PHASE_RU[phase];
  const pct = Math.round(scan.progress_percent || 0);
  if (meta) {
    return {
      label: `${meta.label}${pct ? ` · ${pct}%` : ""}`,
      tip: meta.tip,
    };
  }
  return {
    label: phase ? `Фаза: ${phase}${pct ? ` · ${pct}%` : ""}` : "Идёт проверка…",
    tip: "Шаги скана видны во вкладке «Журнал».",
  };
}

interface Props {
  scanId: string;
  scan: Scan | null;
  findingsCount: number;
  confirmedCount: number;
  onExportPdf: () => void;
  exportLoading?: boolean;
  isOwner?: boolean;
}

export function ScanResultHero({
  scanId,
  scan,
  findingsCount,
  confirmedCount,
  onExportPdf,
  exportLoading,
  isOwner = true,
}: Props) {
  const [health, setHealth] = useState<SmbHealth | null>(null);

  useEffect(() => {
    if (!scanId || scan?.status !== "completed") {
      setHealth(null);
      return;
    }
    api
      .getSmbHealth(scanId, true)
      .then(setHealth)
      .catch(() => setHealth(null));
  }, [scanId, scan?.status]);

  const done = scan?.status === "completed";
  const score = health?.health_score;
  const progress = humanProgress(scan);

  return (
    <section
      className={cn(
        "rounded-xl border p-5 space-y-4",
        done && health?.protected_enough
          ? "border-emerald-200 bg-emerald-50/80 shadow-soft"
          : done
            ? "border-amber-200 bg-amber-50/70 shadow-soft"
            : "border-border bg-card shadow-soft"
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1.5 min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            {scan ? <StatusBadge status={scan.status} /> : null}
            <p className="text-sm font-medium">{progress.label}</p>
          </div>
          {!done && progress.tip ? (
            <p className="text-xs text-muted-foreground max-w-xl">{progress.tip}</p>
          ) : null}
          {done && score != null ? (
            <p className="text-lg font-semibold tracking-tight">
              Оценка защиты
              {health?.risk_ru ? (
                <span className="ml-2 text-sm font-normal text-muted-foreground">
                  · риск {health.risk_ru}
                </span>
              ) : null}
            </p>
          ) : null}
          {done ? (
            <p className="text-sm text-muted-foreground">
              Находок: {findingsCount}
              {isOwner ? ` · важных в отчёте: ${confirmedCount}` : null}
              {health?.protected_enough ? " · условно защищён" : null}
            </p>
          ) : (
            <p className="text-xs text-muted-foreground">
              Прогресс обновляется сам. Вкладка «Журнал» показывает, что именно сейчас
              проверяется.
            </p>
          )}
          {done && health?.verdict_ru ? (
            <p className="text-sm max-w-2xl leading-relaxed">{health.verdict_ru}</p>
          ) : null}
        </div>
        {done && score != null ? <ScoreRing score={score} size={80} /> : null}
      </div>

      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="default" className="gap-1.5" asChild>
          <a href="#scan-main">
            <ListChecks className="h-3.5 w-3.5" />
            {isOwner ? "Смотреть находки" : "Находки / журнал"}
          </a>
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="gap-1.5"
          onClick={onExportPdf}
          disabled={exportLoading || !done}
          title="PDF с описанием находок и шагами для команды"
        >
          <FileDown className="h-3.5 w-3.5" />
          {exportLoading ? "PDF…" : "Скачать PDF"}
        </Button>
        {isOwner ? (
          <Button size="sm" variant="outline" asChild>
            <Link href={`/smb?scan=${scanId}`}>Отчёт для бизнеса</Link>
          </Button>
        ) : null}
        {done ? (
          <a
            className="text-xs px-3 py-2 rounded border border-border hover:bg-muted"
            href={`${process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000"}/api/v1/smb/scans/${scanId}/report.md`}
            target="_blank"
            rel="noreferrer"
            title="Текстовый отчёт Markdown"
          >
            Markdown
          </a>
        ) : null}
      </div>

      {done && (health?.top_actions || []).length > 0 ? (
        <div className="space-y-2 border-t border-border/60 pt-3">
          <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">
            Сделайте сейчас
          </p>
          <ol className="space-y-2">
            {(health?.top_actions || []).slice(0, 3).map((a, i) => (
              <li key={i} className="text-sm rounded-lg border border-border/40 bg-background/40 px-3 py-2">
                <span className="font-medium">
                  {i + 1}. {a.title_ru}
                </span>
                {a.why_ru ? (
                  <span className="block text-xs text-muted-foreground mt-0.5">{a.why_ru}</span>
                ) : null}
              </li>
            ))}
          </ol>
        </div>
      ) : null}
    </section>
  );
}
