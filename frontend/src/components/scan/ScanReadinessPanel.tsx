"use client";

import type { ScanReadiness } from "@/lib/api";
import { cn } from "@/lib/utils";

interface Props {
  readiness: ScanReadiness | null;
  loading?: boolean;
  onApplyBrowser?: () => void;
  onApplySecondRole?: () => void;
}

export function ScanReadinessPanel({
  readiness,
  loading,
  onApplyBrowser,
  onApplySecondRole,
}: Props) {
  if (loading) {
    return (
      <section className="rounded-lg border border-border p-3 text-xs text-muted-foreground">
        Проверка готовности конфига…
      </section>
    );
  }
  if (!readiness) return null;

  const score = readiness.predicted_coverage?.score ?? 0;
  const verdictColor =
    readiness.verdict === "ready_for_deep_audit"
      ? "border-emerald-500/40 bg-emerald-500/5"
      : readiness.verdict === "blocked"
        ? "border-amber-500/40 bg-amber-500/5"
        : "border-border bg-muted/20";

  return (
    <section className={cn("rounded-lg border p-4 space-y-2 text-sm", verdictColor)}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="font-medium">Готовность к аудиту (coverage)</p>
        <span className="tabular-nums font-semibold">{score}/100</span>
      </div>
      <p className="text-xs text-muted-foreground">{readiness.client_message_ru}</p>
      <p className="text-xs">
        client_sleep_ok: <strong>нет</strong> (DAST никогда не выдаёт «спите спокойно» сам по себе)
        {readiness.deep_audit_ready ? " · deep_audit_ready: да" : " · deep_audit_ready: нет"}
      </p>

      {(readiness.blockers?.length ?? 0) > 0 ? (
        <div>
          <p className="text-xs font-medium text-amber-200 mb-1">Blockers</p>
          <ul className="text-xs space-y-1">
            {readiness.blockers!.map((b) => (
              <li key={b.id}>
                • {b.title_ru}
                {b.id === "need_browser" && onApplyBrowser ? (
                  <button
                    type="button"
                    className="ml-2 underline text-primary"
                    onClick={onApplyBrowser}
                  >
                    Включить Browser
                  </button>
                ) : null}
                {b.id === "need_second_role" && onApplySecondRole ? (
                  <button
                    type="button"
                    className="ml-2 underline text-primary"
                    onClick={onApplySecondRole}
                  >
                    Включить Second role
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {(readiness.recommendations?.length ?? 0) > 0 ? (
        <div>
          <p className="text-xs font-medium mb-1">Рекомендации</p>
          <ul className="text-xs text-muted-foreground space-y-1">
            {readiness.recommendations!.slice(0, 4).map((r) => (
              <li key={r.id}>
                • {r.title_ru}
                {r.id === "need_browser" && onApplyBrowser ? (
                  <button
                    type="button"
                    className="ml-2 underline text-primary"
                    onClick={onApplyBrowser}
                  >
                    Включить
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {(readiness.manual_remaining?.length ?? 0) > 0 ? (
        <p className="text-[11px] text-muted-foreground">
          Вручную после DAST:{" "}
          {readiness.manual_remaining!.map((m) => m.title_ru).join(" · ")}
        </p>
      ) : null}
    </section>
  );
}
