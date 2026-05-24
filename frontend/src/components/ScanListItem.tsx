import Link from "next/link";
import { ArrowRight, Clock } from "lucide-react";
import { StatusBadge } from "@/components/StatusBadge";
import type { Scan } from "@/lib/api";
import { cn } from "@/lib/utils";

export function ScanListItem({ scan }: { scan: Scan }) {
  const running = scan.status === "running" || scan.status === "pending";

  return (
    <Link
      href={`/scans/${scan.id}`}
      className={cn(
        "group flex flex-col gap-3 rounded-xl border border-border/80 p-4 transition-all",
        "bg-card/50 hover:bg-card hover:border-primary/30 hover:shadow-md hover:shadow-primary/5"
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-mono text-sm text-foreground/90 truncate">
            {scan.id.slice(0, 8)}…
          </p>
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground mt-1">
            <Clock className="h-3 w-3" />
            {scan.current_phase || "Waiting"} · {scan.progress_percent.toFixed(0)}%
          </p>
        </div>
        <StatusBadge status={scan.status} />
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
