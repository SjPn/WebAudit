"use client";

import type { Target } from "@/lib/api";
import { AlertTriangle } from "lucide-react";

interface Props {
  target: Target | null;
}

export function ScopeBanner({ target }: Props) {
  if (!target) return null;
  const hasNotes =
    target.client_name ||
    target.environment ||
    target.scope_notes ||
    target.roe_restrictions ||
    target.business_context;
  if (!hasNotes) return null;

  return (
    <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-sm space-y-2">
      <div className="flex items-center gap-2 font-medium text-amber-200">
        <AlertTriangle className="h-4 w-4" />
        Scope & ROE
      </div>
      {target.client_name ? (
        <p>
          <span className="text-muted-foreground">Клиент:</span> {target.client_name}
        </p>
      ) : null}
      {target.environment ? (
        <p>
          <span className="text-muted-foreground">Среда:</span>{" "}
          <span className="uppercase font-semibold">{target.environment}</span>
        </p>
      ) : null}
      {target.business_context ? <p>{target.business_context}</p> : null}
      {target.scope_notes ? (
        <p>
          <span className="text-muted-foreground">Scope:</span> {target.scope_notes}
        </p>
      ) : null}
      {target.roe_restrictions ? (
        <p className="text-amber-300 font-medium">Запрещено: {target.roe_restrictions}</p>
      ) : null}
    </div>
  );
}
