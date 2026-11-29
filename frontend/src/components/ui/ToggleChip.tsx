"use client";

import { Check } from "lucide-react";
import { cn } from "@/lib/utils";

interface Props {
  checked: boolean;
  onChange: () => void;
  title: string;
  description?: string;
  statusNote?: string;
  compact?: boolean;
  disabled?: boolean;
}

export function ToggleChip({
  checked,
  onChange,
  title,
  description,
  statusNote,
  compact,
  disabled,
}: Props) {
  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={checked}
      disabled={disabled}
      onClick={onChange}
      className={cn(
        "group relative flex w-full text-left rounded-lg border transition-all duration-200",
        "focus-ring disabled:opacity-50 disabled:pointer-events-none",
        compact ? "p-2.5 gap-2" : "p-3.5 gap-3",
        checked
          ? "border-primary/50 bg-primary/10 shadow-[0_0_0_1px_hsl(var(--primary)/0.2)]"
          : "border-border/80 bg-muted/20 hover:border-border hover:bg-muted/40"
      )}
    >
      <span
        className={cn(
          "flex shrink-0 items-center justify-center rounded-md border transition-colors",
          compact ? "h-4 w-4 mt-0.5" : "h-5 w-5",
          checked
            ? "border-primary bg-primary text-primary-foreground"
            : "border-muted-foreground/40 bg-transparent group-hover:border-muted-foreground/60"
        )}
      >
        {checked && <Check className={compact ? "h-2.5 w-2.5" : "h-3 w-3"} strokeWidth={3} />}
      </span>
      <span className="min-w-0 flex-1">
        <span className={cn("font-medium block truncate", compact ? "text-xs" : "text-sm")}>
          {title}
        </span>
        {description && !compact && (
          <span className="text-xs text-muted-foreground line-clamp-2 mt-0.5 leading-relaxed">
            {description}
          </span>
        )}
        {statusNote && checked && !compact && (
          <span
            className={cn(
              "text-[11px] mt-1 block font-medium",
              statusNote.includes("Нужен") ? "text-amber-400" : "text-emerald-500/90"
            )}
          >
            {statusNote}
          </span>
        )}
      </span>
    </button>
  );
}

export function SelectBar({
  onSelectAll,
  onSelectNone,
  label,
}: {
  onSelectAll: () => void;
  onSelectNone: () => void;
  label?: string;
}) {
  return (
    <div className="flex items-center justify-between gap-2 mb-3">
      {label && <p className="text-sm font-medium text-foreground/90">{label}</p>}
      <div className="flex gap-2 ml-auto">
        <button
          type="button"
          className="text-xs text-primary hover:underline focus-ring rounded px-1"
          onClick={onSelectAll}
        >
          Select all
        </button>
        <span className="text-muted-foreground/40">·</span>
        <button
          type="button"
          className="text-xs text-muted-foreground hover:text-foreground focus-ring rounded px-1"
          onClick={onSelectNone}
        >
          Clear
        </button>
      </div>
    </div>
  );
}
