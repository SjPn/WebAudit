"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Shield } from "lucide-react";
import { cn } from "@/lib/utils";
import { NAV_HINTS } from "@/lib/uiHints";
import { Tooltip } from "@/components/ui/Tooltip";

const NAV = [
  { href: "/", label: "New scan" },
  { href: "/targets", label: "Targets" },
  { href: "/findings", label: "Findings" },
  { href: "/red", label: "Red team" },
] as const;

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();

  return (
    <div className="min-h-screen page-gradient">
      <header className="sticky top-0 z-50 border-b border-border/60 bg-background/70 backdrop-blur-xl">
        <div className="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <Link href="/" className="flex items-center gap-2.5 group shrink-0">
            <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/15 text-primary ring-1 ring-primary/25 group-hover:bg-primary/20 transition-colors">
              <Shield className="h-5 w-5" />
            </span>
            <span>
              <span className="block text-base font-semibold tracking-tight">WEBAUDIT</span>
              <span className="block text-[10px] uppercase tracking-widest text-muted-foreground">
                Authorized testing
              </span>
            </span>
          </Link>

          <nav className="flex items-center gap-1">
            {NAV.map(({ href, label }) => (
              <Tooltip key={href} content={NAV_HINTS[href] ?? ""} className="w-auto">
                <Link
                  href={href}
                  title={NAV_HINTS[href]}
                  className={cn(
                    "nav-link",
                    (href === "/" ? pathname === "/" : pathname.startsWith(href)) && "nav-link-active"
                  )}
                >
                  {label}
                </Link>
              </Tooltip>
            ))}
          </nav>
        </div>
      </header>

      <main className="max-w-6xl mx-auto px-4 sm:px-6 py-8 pb-24">{children}</main>

      <footer className="border-t border-border/40 py-4 text-center text-xs text-muted-foreground px-4">
        Только авторизованное тестирование. Наведи на пункт меню — краткая подсказка.
      </footer>
    </div>
  );
}
