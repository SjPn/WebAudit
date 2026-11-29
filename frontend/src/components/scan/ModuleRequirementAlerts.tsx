"use client";

import { Alert } from "@/components/ui/Alert";
import type { RequirementAlert } from "@/lib/moduleRequirements";

export function ModuleRequirementAlerts({ alerts }: { alerts: RequirementAlert[] }) {
  if (!alerts.length) return null;
  return (
    <div className="space-y-2 mb-3">
      {alerts.map((a) => (
        <Alert key={a.id} variant={a.variant === "success" ? "success" : a.variant}>
          <div>
            <p className="font-medium">{a.title}</p>
            <p className="text-xs mt-0.5 opacity-90 leading-relaxed">{a.body}</p>
          </div>
        </Alert>
      ))}
    </div>
  );
}
