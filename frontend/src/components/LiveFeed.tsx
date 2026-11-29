"use client";

import type { ScanEvent } from "@/lib/api";
import {
  getActivityDetail,
  verdictForDisplay,
  verdictLabelText,
  VERDICT_STYLES,
} from "@/lib/scanActivity";
import { cn } from "@/lib/utils";
import { ChevronRight, Radio } from "lucide-react";

const LEVEL_STYLES: Record<string, string> = {
  info: "border-border/60 bg-muted/20",
  warning: "border-amber-500/30 bg-amber-500/5",
  error: "border-red-500/30 bg-red-500/5",
};

interface Props {
  events: ScanEvent[];
  onSelect?: (ev: ScanEvent) => void;
  selectedId?: string | null;
  className?: string;
}

export function LiveFeed({ events, onSelect, selectedId, className }: Props) {
  if (events.length === 0) {
    return (
      <div>
        <Radio className="h-8 w-8 mx-auto text-muted-foreground/40 mb-3" />
        <p className="text-sm text-muted-foreground text-center max-w-sm mx-auto">
          События появятся во время скана: проверки заголовков, пути, fuzz, логин, findings.
        </p>
      </div>
    );
  }

  return (
    <ul
      className={cn(
        "space-y-2.5 overflow-y-auto pr-1 h-full",
        className ?? "max-h-[420px]"
      )}
    >
      {events.map((ev) => {
        const d = getActivityDetail(ev);
        const verdict = verdictForDisplay(ev, events);
        const clickable = Boolean(onSelect);
        const resp =
          d.response_summary ||
          (typeof d.output === "string" ? d.output : "");
        const preview =
          resp.slice(0, 220) ||
          d.reasoning?.slice(0, 200) ||
          d.command ||
          "";

        return (
          <li key={ev.id}>
            <button
              type="button"
              disabled={!clickable}
              onClick={() => onSelect?.(ev)}
              className={cn(
                "w-full text-left rounded-lg border px-4 py-3.5 text-base transition-colors",
                LEVEL_STYLES[ev.level] ?? LEVEL_STYLES.info,
                clickable && "hover:border-primary/50 cursor-pointer",
                selectedId === ev.id && "ring-1 ring-primary border-primary/60"
              )}
            >
              <div className="flex justify-between gap-2 mb-1.5 items-start">
                <div className="flex flex-wrap gap-2 items-center min-w-0">
                  <span className="text-xs font-semibold uppercase tracking-wider text-primary/80">
                    {ev.event_type.replace(/_/g, " ")}
                  </span>
                  <span
                    className={cn(
                      "text-xs px-2 py-0.5 rounded border font-medium",
                      VERDICT_STYLES[verdict]
                    )}
                  >
                    {verdictLabelText(ev, events)}
                  </span>
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <time className="text-xs text-muted-foreground tabular-nums">
                    {ev.created_at ? new Date(ev.created_at).toLocaleTimeString() : ""}
                  </time>
                  {clickable && (
                    <ChevronRight className="h-4 w-4 text-muted-foreground" />
                  )}
                </div>
              </div>
              <p className="text-foreground leading-snug font-medium">{ev.message}</p>
              {d.step && d.step !== ev.message && (
                <p className="text-sm text-muted-foreground mt-1">{d.step}</p>
              )}
              {preview && (
                <p className="text-sm text-muted-foreground mt-2 line-clamp-3 leading-relaxed">
                  {preview}
                </p>
              )}
              {d.command && (
                <p className="text-sm font-mono text-primary/80 mt-2 break-all">{d.command}</p>
              )}
            </button>
          </li>
        );
      })}
    </ul>
  );
}