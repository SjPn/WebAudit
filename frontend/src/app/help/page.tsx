"use client";

import Link from "next/link";
import { PageHeader } from "@/components/ui/PageHeader";
import { Button } from "@/components/ui/button";
import { useUiMode } from "@/lib/uiMode";
import { HELP_GLOSSARY, HELP_SECTIONS, helpSectionsFor } from "@/lib/helpContent";
import { cn } from "@/lib/utils";

export default function HelpPage() {
  const { isOwner } = useUiMode();
  const recommended = new Set(helpSectionsFor(isOwner ? "owner" : "specialist").map((s) => s.id));

  return (
    <div className="animate-fade-in max-w-3xl space-y-8">
      <PageHeader
        title="Инструкция"
        description="Как пользоваться WEBAUDIT: первый скан, пресеты, находки, отчёты и типичные проблемы."
        action={
          <Button asChild>
            <Link href={isOwner ? "/smb" : "/scans/new"}>
              {isOwner ? "К проверке" : "Новый скан"}
            </Link>
          </Button>
        }
      />

      <div className="rounded-2xl border border-teal-200 bg-gradient-to-br from-teal-50 to-white p-5 shadow-soft space-y-2">
        <p className="text-sm font-semibold text-teal-950">
          Сейчас режим: {isOwner ? "Владелец" : "Специалист"}
        </p>
        <p className="text-sm text-muted-foreground leading-relaxed">
          Разделы, помеченные «рекомендуем», важнее для вашего режима. Переключатель в шапке меняет
          подсветку; полный текст инструкции всегда на этой странице. Быстрая справка — кнопка
          «Помощь» справа внизу.
        </p>
      </div>

      <nav className="glass-card p-4">
        <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-2">
          Содержание
        </p>
        <ol className="grid sm:grid-cols-2 gap-1.5 text-sm">
          {HELP_SECTIONS.map((s, i) => (
            <li key={s.id}>
              <a href={`#${s.id}`} className="text-primary hover:underline">
                {i + 1}. {s.title}
                {recommended.has(s.id) ? (
                  <span className="ml-1 text-[10px] text-teal-700">· реком.</span>
                ) : null}
              </a>
            </li>
          ))}
        </ol>
      </nav>

      <div className="space-y-6">
        {HELP_SECTIONS.map((s, i) => (
          <section
            key={s.id}
            id={s.id}
            className={cn(
              "scroll-mt-28 rounded-2xl border bg-card p-5 sm:p-6 shadow-soft space-y-3",
              recommended.has(s.id) ? "border-teal-200" : "border-border"
            )}
          >
            <div className="flex flex-wrap items-baseline gap-2">
              <span className="text-xs font-mono text-muted-foreground">
                {String(i + 1).padStart(2, "0")}
              </span>
              <h2 className="text-lg font-semibold tracking-tight">{s.title}</h2>
              <span className="text-[10px] uppercase tracking-wide text-muted-foreground border border-border rounded-full px-2 py-0.5">
                {s.audience === "all"
                  ? "для всех"
                  : s.audience === "owner"
                    ? "владелец"
                    : "специалист"}
              </span>
              {recommended.has(s.id) ? (
                <span className="text-[10px] uppercase tracking-wide text-teal-800 bg-teal-50 border border-teal-100 rounded-full px-2 py-0.5">
                  рекомендуем
                </span>
              ) : null}
            </div>
            <div className="space-y-2 text-sm text-muted-foreground leading-relaxed">
              {s.body.map((p, idx) =>
                p ? (
                  <p key={idx}>{p}</p>
                ) : (
                  <div key={idx} className="h-1" />
                )
              )}
            </div>
            {s.id === "glossary" ? (
              <dl className="space-y-3 pt-1">
                {HELP_GLOSSARY.map((g) => (
                  <div
                    key={g.term}
                    className="rounded-xl border border-border/80 bg-muted/25 px-3.5 py-3"
                  >
                    <dt className="text-sm font-semibold text-foreground font-mono">{g.term}</dt>
                    <dd className="text-sm text-muted-foreground mt-1 leading-relaxed">{g.plain}</dd>
                  </div>
                ))}
              </dl>
            ) : null}
            {s.steps?.length ? (
              <div>
                <p className="text-xs font-semibold uppercase tracking-wide text-foreground mb-2">
                  Шаги
                </p>
                <ol className="space-y-2">
                  {s.steps.map((step, idx) => (
                    <li
                      key={idx}
                      className="flex gap-3 text-sm rounded-xl border border-border/80 bg-muted/30 px-3 py-2.5"
                    >
                      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-teal-100 text-teal-800 text-xs font-semibold">
                        {idx + 1}
                      </span>
                      <span className="pt-0.5">{step}</span>
                    </li>
                  ))}
                </ol>
              </div>
            ) : null}
            {s.tips?.length ? (
              <div className="rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 space-y-1">
                <p className="text-xs font-semibold uppercase tracking-wide text-amber-800/80">
                  На заметку
                </p>
                {s.tips.map((t, idx) => (
                  <p key={idx}>• {t}</p>
                ))}
              </div>
            ) : null}
          </section>
        ))}
      </div>

      <p className="text-xs text-muted-foreground pb-4">
        Документация в репозитории:{" "}
        <code className="bg-muted px-1 rounded">docs/USER_GUIDE.md</code>,{" "}
        <code className="bg-muted px-1 rounded">docs/TROUBLESHOOTING.md</code>.
      </p>
    </div>
  );
}
