"use client";

import { HelpCircle } from "lucide-react";
import { Tooltip } from "@/components/ui/Tooltip";
import { cn } from "@/lib/utils";

interface Props {
  content: string;
  className?: string;
  side?: "top" | "bottom";
}

/** Small (?) icon — hover for help text. */
export function InfoTip({ content, className }: Props) {
  if (!content) return null;

  return (
    <Tooltip content={content} className={cn("inline-flex w-auto", className)}>
      <button
        type="button"
        tabIndex={-1}
        className="inline-flex p-0.5 rounded-md text-muted-foreground hover:text-foreground focus-ring"
        aria-label="Подсказка"
        onClick={(e) => e.preventDefault()}
      >
        <HelpCircle className="h-3.5 w-3.5" />
      </button>
    </Tooltip>
  );
}

/** One-line hint under section headers. */
export function SectionHint({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <p className={cn("text-xs text-muted-foreground leading-relaxed mb-3", className)}>{children}</p>
  );
}
