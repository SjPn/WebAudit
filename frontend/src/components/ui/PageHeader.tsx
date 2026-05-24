import { cn } from "@/lib/utils";
import { InfoTip } from "@/components/ui/InfoTip";

export function PageHeader({
  title,
  description,
  tip,
  action,
  className,
}: {
  title: string;
  description?: string;
  tip?: string;
  action?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 mb-8",
        className
      )}
    >
      <div className="space-y-1.5 max-w-2xl">
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight flex items-center gap-2">
          {title}
          {tip ? <InfoTip content={tip} /> : null}
        </h1>
        {description && (
          <p className="text-muted-foreground text-sm sm:text-base leading-relaxed">{description}</p>
        )}
      </div>
      {action && <div className="shrink-0">{action}</div>}
    </div>
  );
}
