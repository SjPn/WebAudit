import { cn } from "@/lib/utils";
import { InfoTip } from "@/components/ui/InfoTip";

export function Label({
  className,
  hint,
  tooltip,
  children,
  ...props
}: React.LabelHTMLAttributes<HTMLLabelElement> & { hint?: string; tooltip?: string }) {
  return (
    <div className="space-y-1.5">
      <label
        className={cn(
          "text-sm font-medium text-foreground/90 leading-none flex items-center gap-1.5",
          className
        )}
        {...props}
      >
        {children}
        {tooltip ? <InfoTip content={tooltip} /> : null}
      </label>
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}
