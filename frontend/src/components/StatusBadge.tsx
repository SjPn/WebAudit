import { Badge } from "@/components/ui/badge";

const MAP: Record<string, "success" | "warning" | "default" | "secondary" | "critical"> = {
  completed: "success",
  running: "default",
  pending: "secondary",
  paused: "warning",
  stopped: "warning",
  error: "critical",
  stale: "warning",
};

export function StatusBadge({ status }: { status: string }) {
  const key = status.toLowerCase();
  const variant = MAP[key] ?? "secondary";
  const label = key === "stale" ? "завис" : status;
  return (
    <Badge variant={variant} className="capitalize">
      {label}
    </Badge>
  );
}
