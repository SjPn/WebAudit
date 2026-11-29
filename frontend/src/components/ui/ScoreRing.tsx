"use client";

import { cn } from "@/lib/utils";

interface Props {
  score: number;
  size?: number;
  className?: string;
  label?: string;
}

function tone(score: number): { stroke: string; text: string; track: string } {
  if (score >= 80)
    return { stroke: "stroke-emerald-500", text: "text-emerald-700", track: "stroke-emerald-100" };
  if (score >= 55)
    return { stroke: "stroke-amber-500", text: "text-amber-700", track: "stroke-amber-100" };
  return { stroke: "stroke-red-500", text: "text-red-700", track: "stroke-red-100" };
}

/** Circular health score for owner-facing surfaces. */
export function ScoreRing({ score, size = 72, className, label = "из 100" }: Props) {
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const r = 18;
  const c = 2 * Math.PI * r;
  const offset = c - (clamped / 100) * c;
  const t = tone(clamped);

  return (
    <div
      className={cn("relative inline-flex items-center justify-center", className)}
      style={{ width: size, height: size }}
    >
      <svg viewBox="0 0 44 44" className="h-full w-full -rotate-90" aria-hidden>
        <circle cx="22" cy="22" r={r} fill="none" className={t.track} strokeWidth="4" />
        <circle
          cx="22"
          cy="22"
          r={r}
          fill="none"
          className={cn(t.stroke, "transition-[stroke-dashoffset] duration-700")}
          strokeWidth="4"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={cn("text-lg font-bold tabular-nums leading-none", t.text)}>{clamped}</span>
        <span className="text-[9px] text-muted-foreground mt-0.5">{label}</span>
      </div>
    </div>
  );
}
