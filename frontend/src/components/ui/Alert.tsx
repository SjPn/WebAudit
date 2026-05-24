import { AlertCircle, CheckCircle2, Info } from "lucide-react";
import { cn } from "@/lib/utils";

const styles = {
  error: "border-red-500/30 bg-red-500/10 text-red-200",
  destructive: "border-red-500/30 bg-red-500/10 text-red-200",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-100",
  success: "border-emerald-500/30 bg-emerald-500/10 text-emerald-100",
  info: "border-primary/30 bg-primary/10 text-foreground",
};

const icons = {
  error: AlertCircle,
  destructive: AlertCircle,
  warning: AlertCircle,
  success: CheckCircle2,
  info: Info,
};

export function Alert({
  variant = "info",
  children,
  action,
  className,
}: {
  variant?: keyof typeof styles;
  children: React.ReactNode;
  action?: React.ReactNode;
  className?: string;
}) {
  const Icon = icons[variant];
  return (
    <div
      className={cn(
        "flex gap-3 rounded-lg border p-3.5 text-sm",
        styles[variant],
        className
      )}
      role="alert"
    >
      <Icon className="h-5 w-5 shrink-0 opacity-80" />
      <div className="flex-1 min-w-0 leading-relaxed">{children}</div>
      {action && <div className="shrink-0 self-center">{action}</div>}
    </div>
  );
}
