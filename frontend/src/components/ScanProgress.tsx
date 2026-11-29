"use client";

import { useEffect, useState } from "react";
import type { Scan } from "@/lib/api";
import { wsScanUrl } from "@/lib/api";
import { StatusBadge } from "@/components/StatusBadge";
import { cn } from "@/lib/utils";

interface Props {
  scan: Scan;
  onUpdate?: (data: ScanProgressEvent) => void;
  /** Slim inline bar inside scan overview (no large card). */
  compact?: boolean;
}

export type ScanProgressEvent = {
  type?: string;
  status?: string;
  progress?: number;
  phase?: string | null;
  phases?: Scan["phases"];
  endpoints_count?: number;
  transactions_count?: number;
  findings_count?: number;
  recent_events?: Array<{
    event_type: string;
    level: string;
    message: string;
    detail?: Record<string, unknown>;
    created_at?: string;
  }>;
};

export function ScanProgress({ scan, onUpdate, compact = false }: Props) {
  const [progress, setProgress] = useState(scan.progress_percent);
  const [phase, setPhase] = useState(scan.current_phase);
  const [status, setStatus] = useState(scan.status);

  useEffect(() => {
    setProgress(scan.progress_percent);
    setPhase(scan.current_phase);
    setStatus(scan.status);
  }, [scan.progress_percent, scan.current_phase, scan.status]);

  useEffect(() => {
    if (status !== "running" && status !== "pending") return;
    const ws = new WebSocket(wsScanUrl(scan.id));
    ws.onmessage = (ev) => {
      const data = JSON.parse(ev.data) as ScanProgressEvent;
      if (data.progress != null) setProgress(data.progress);
      if (data.phase != null) setPhase(data.phase);
      if (data.status != null) setStatus(data.status);
      onUpdate?.(data);
    };
    const ping = setInterval(() => {
      if (ws.readyState === WebSocket.OPEN) ws.send("ping");
    }, 5000);
    return () => {
      clearInterval(ping);
      ws.close();
    };
  }, [scan.id, status, onUpdate]);

  const running = status === "running" || status === "pending";

  if (compact) {
    return (
      <div className="flex flex-col gap-1 min-w-0 flex-1">
        <div className="flex items-center gap-2">
          <div
            className={cn(
              "h-1.5 flex-1 rounded-full bg-muted overflow-hidden min-w-[120px]",
              running && "ring-1 ring-primary/20"
            )}
          >
            <div
              className={cn(
                "h-full rounded-full transition-all duration-700 ease-out bg-primary/80"
              )}
              style={{ width: `${Math.min(progress, 100)}%` }}
            />
          </div>
          <StatusBadge status={status} />
        </div>
        {running && phase === "fuzz" && (
          <p className="text-[10px] text-muted-foreground truncate">
            Fuzz: проверка параметров — может занять несколько минут
          </p>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="text-xs text-muted-foreground uppercase tracking-wide mb-1">Current phase</p>
          <p className="text-lg font-semibold capitalize">{phase?.replace(/_/g, " ") || "—"}</p>
        </div>
        <StatusBadge status={status} />
      </div>

      <div className="relative pt-2">
        <p className="absolute right-0 -top-1 text-sm font-mono tabular-nums text-muted-foreground">
          {progress.toFixed(0)}%
        </p>
        <div
          className={cn(
            "h-3 rounded-full bg-muted overflow-hidden",
            running && "ring-1 ring-primary/20"
          )}
        >
          <div
            className={cn(
              "h-full rounded-full transition-all duration-700 ease-out",
              running
                ? "bg-gradient-to-r from-primary/80 to-primary"
                : "bg-primary/60"
            )}
            style={{ width: `${Math.min(progress, 100)}%` }}
          ></div>
        </div>
      </div>
    </div>
  );
}
