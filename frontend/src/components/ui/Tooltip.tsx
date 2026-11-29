"use client";

import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

interface Props {
  content: string;
  children: ReactNode;
  className?: string;
  /** Where the bubble sits relative to the trigger. Default: above. */
  side?: "top" | "bottom";
}

/** Hover tooltip — brief help on attack types and options. */
export function Tooltip({ content, children, className, side = "top" }: Props) {
  if (!content) return <>{children}</>;

  const below = side === "bottom";

  return (
    <span className={cn("relative inline-flex w-full group/tooltip", className)}>
      {children}
      <span
        role="tooltip"
        className={cn(
          "pointer-events-none absolute z-50 left-1/2 -translate-x-1/2",
          below ? "top-full mt-2" : "bottom-full mb-2",
          "w-[min(18rem,calc(100vw-2rem))] px-3 py-2 rounded-lg text-xs leading-relaxed",
          "bg-popover text-popover-foreground border border-border shadow-lg",
          "opacity-0 scale-95 group-hover/tooltip:opacity-100 group-hover/tooltip:scale-100",
          "transition-all duration-150",
          "group-focus-within/tooltip:opacity-100 group-focus-within/tooltip:scale-100"
        )}
      >
        {content}
        <span
          className={cn(
            "absolute left-1/2 -translate-x-1/2 border-4 border-transparent",
            below
              ? "bottom-full mb-[-1px] border-b-border"
              : "top-full -mt-px border-t-border"
          )}
          aria-hidden
        />
      </span>
    </span>
  );
}
