import { AlertCircle, CheckCircle2, Info } from "lucide-react";
import { cn } from "@/lib/utils";

const styles = {
  error: "border-red-200 bg-red-50 text-red-900",
  destructive: "border-red-200 bg-red-50 text-red-900",
  warning: "border-amber-200 bg-amber-50 text-amber-950",
  success: "border-emerald-200 bg-emerald-50 text-emerald-950",
  info: "border-teal-200 bg-teal-50 text-teal-950",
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
        "flex gap-3 rounded-xl border p-3.5 text-sm shadow-sm",
        styles[variant],
        className
      )}
      role="alert"
    >
      <Icon className="h-5 w-5 shrink-0 opacity-80 mt-0.5" />
      <div className="flex-1 min-w-0 leading-relaxed">{children}</div>
      {action && <div className="shrink-0 self-center">{action}</div>}
    </div>
  );
}
