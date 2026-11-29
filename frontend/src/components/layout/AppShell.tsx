"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Shield } from "lucide-react";
import { cn } from "@/lib/utils";
import { NAV_HINTS } from "@/lib/uiHints";
import { Tooltip } from "@/components/ui/Tooltip";
import { HelpPanel } from "@/components/layout/HelpPanel";
import { UiModeProvider, useUiMode, type UiMode } from "@/lib/uiMode";

type NavItem = { href: string; label: string; modes: UiMode[] };

const NAV: NavItem[] = [
  { href: "/", label: "Панель", modes: ["owner", "specialist"] },
  { href: "/smb", label: "Для бизнеса", modes: ["owner", "specialist"] },
  { href: "/scans/new", label: "Новый скан", modes: ["owner", "specialist"] },
  { href: "/scans", label: "Сканы", modes: ["owner", "specialist"] },
  { href: "/findings", label: "Находки", modes: ["specialist"] },
  { href: "/targets", label: "Цели", modes: ["specialist"] },
  { href: "/red", label: "Red team", modes: ["specialist"] },
  { href: "/help", label: "Помощь", modes: ["owner", "specialist"] },
];

function isActive(pathname: string, href: string): boolean {
  if (href === "/") return pathname === "/";
  if (href === "/scans") {
    return (
      pathname === "/scans" ||
      (pathname.startsWith("/scans/") && !pathname.startsWith("/scans/new"))
    );
  }
  if (href === "/scans/new") return pathname === "/scans/new";
  return pathname === href || pathname.startsWith(`${href}/`);
}

function ModeToggle() {
  const { mode, setMode } = useUiMode();
  const router = useRouter();

  function pick(next: UiMode) {
    setMode(next);
    if (next === "owner" && typeof window !== "undefined" && window.location.pathname.startsWith("/red")) {
      router.push("/smb");
    }
  }

  return (
    <div
      className="inline-flex items-center rounded-full border border-border bg-muted/60 p-0.5 text-xs shadow-sm"
      role="group"
      aria-label="Режим интерфейса"
    >
      <button
        type="button"
        onClick={() => pick("owner")}
        className={cn(
          "px-3 py-1.5 rounded-full transition-all",
          mode === "owner"
            ? "bg-card text-foreground shadow-sm font-medium"
            : "text-muted-foreground hover:text-foreground"
        )}
        title="Простые формулировки, оценка, отчёт для владельца"
      >
        Владелец
      </button>
      <button
        type="button"
        onClick={() => pick("specialist")}
        className={cn(
          "px-3 py-1.5 rounded-full transition-all",
          mode === "specialist"
            ? "bg-card text-foreground shadow-sm font-medium"
            : "text-muted-foreground hover:text-foreground"
        )}
        title="Полный DAST: Live, HTTP, Red, все находки"
      >
        Специалист
      </button>
    </div>
  );
}

function ShellInner({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { mode, isOwner } = useUiMode();
  const items = NAV.filter((n) => n.modes.includes(mode));

  return (
    <div className="min-h-screen page-gradient flex flex-col">
      <header className="sticky top-0 z-50 border-b border-border/70 bg-card/85 backdrop-blur-xl shadow-[0_1px_0_rgba(15,23,42,0.04)]">
        <div className="max-w-6xl mx-auto px-4 sm:px-6">
          <div className="h-16 flex items-center justify-between gap-4">
            <Link
              href={isOwner ? "/smb" : "/"}
              className="flex items-center gap-3 group shrink-0"
            >
              <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-teal-600 to-cyan-700 text-white shadow-md shadow-teal-700/25 group-hover:shadow-lg group-hover:shadow-teal-700/30 transition-shadow">
                <Shield className="h-5 w-5" />
              </span>
              <span className="leading-tight">
                <span className="block text-[15px] font-semibold tracking-tight text-foreground">
                  WEBAUDIT
                </span>
                <span className="block text-[10px] font-medium uppercase tracking-[0.14em] text-muted-foreground">
                  {isOwner ? "Проверка сайта" : "Authorized testing"}
                </span>
              </span>
            </Link>

            <div className="hidden md:block shrink-0">
              <ModeToggle />
            </div>
          </div>

          <nav
            className="flex flex-wrap items-center gap-1 pb-3 -mt-1"
            aria-label="Основная навигация"
          >
            {items.map(({ href, label }) => (
              <Tooltip
                key={href}
                content={NAV_HINTS[href] ?? ""}
                side="bottom"
                className="w-auto"
              >
                <Link
                  href={href}
                  className={cn("nav-link", isActive(pathname, href) && "nav-link-active")}
                >
                  {label}
                </Link>
              </Tooltip>
            ))}
            <div className="md:hidden ml-auto">
              <ModeToggle />
            </div>
          </nav>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-4 sm:px-6 py-8 pb-20">{children}</main>
      <HelpPanel />

      <footer className="border-t border-border/60 bg-card/50 py-5 text-center text-xs text-muted-foreground px-4">
        Только авторизованное тестирование.
        {isOwner
          ? " Режим «Владелец» — простые итоги. «Специалист» открывает полный DAST."
          : " Режим «Специалист» — полный инструментарий."}
      </footer>
    </div>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <UiModeProvider>
      <ShellInner>{children}</ShellInner>
    </UiModeProvider>
  );
}
