import { Badge } from "@/components/ui/badge";

const MAP: Record<string, "success" | "warning" | "default" | "secondary" | "critical"> = {
  completed: "success",
  running: "default",
  pending: "secondary",
  paused: "warning",
  stopped: "warning",
  error: "critical",
};

export function StatusBadge({ status }: { status: string }) {
  const variant = MAP[status.toLowerCase()] ?? "secondary";
  return (
    <Badge variant={variant} className="capitalize">
      {status}
    </Badge>
  );
}
