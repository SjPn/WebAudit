import Link from "next/link";
import { ArrowRight, Clock } from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";
import type { Scan } from "@/lib/api";
import { cn } from "@/lib/utils";

function formatWhen(iso: string | null | undefined): string {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString(undefined, {
      day: "2-digit",
      month: "short",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function ScanListItem({ scan }: { scan: Scan }) {
  const running = scan.status === "running" || scan.status === "pending";

  return (
    <Link
      href={`/scans/${scan.id}`}
      className={cn(
        "group flex flex-col gap-3 rounded-xl border border-border/80 p-4 transition-all h-full",
        "bg-card/50 hover:bg-card hover:border-primary/30 hover:shadow-md hover:shadow-primary/5",
        scan.hidden && "opacity-75 border-dashed",
        scan.deleted_at && "opacity-60"
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-medium text-sm text-foreground truncate">
            {scan.target_domain || scan.target_url || scan.id.slice(0, 8) + "…"}
          </p>
          {scan.target_url && scan.target_domain && (
            <p className="text-xs text-muted-foreground truncate mt-0.5">{scan.target_url}</p>
          )}
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground mt-1">
            <Clock className="h-3 w-3 shrink-0" />
            {scan.current_phase || "Waiting"} · {scan.progress_percent.toFixed(0)}%
          </p>
          {scan.error_message && (
            <p className="text-[10px] text-red-600 mt-1 line-clamp-2">{scan.error_message}</p>
          )}
          {!scan.error_message && (
            <p className="text-[10px] text-muted-foreground/80 mt-1">
              {scan.completed_at
                ? `Готов: ${formatWhen(scan.completed_at)}`
                : scan.started_at
                  ? `Старт: ${formatWhen(scan.started_at)}`
                  : null}
            </p>
          )}
        </div>
        <div className="flex flex-col items-end gap-1 shrink-0">
          <StatusBadge status={scan.stale ? "stale" : scan.status} />
          {scan.stale && (
            <span className="text-[10px] uppercase text-amber-700">завис</span>
          )}
          {scan.hidden && (
            <span className="text-[10px] uppercase text-muted-foreground">скрыт</span>
          )}
          {scan.deleted_at && (
            <span className="text-[10px] uppercase text-amber-500/90">удалён</span>
          )}
        </div>
      </div>

      <div className="h-1.5 rounded-full bg-muted overflow-hidden">
        <div
          className={cn(
            "h-full rounded-full transition-all duration-500",
            running ? "bg-primary animate-pulse-soft" : "bg-primary/70"
          )}
          style={{ width: `${Math.min(scan.progress_percent, 100)}%` }}
        />
      </div>

      <span className="flex items-center gap-1 text-xs text-primary opacity-0 group-hover:opacity-100 transition-opacity">
        Open scan <ArrowRight className="h-3 w-3" />
      </span>
    </Link>
  );
}
