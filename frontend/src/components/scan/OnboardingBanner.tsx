"use client";

import Link from "next/link";
import { BookOpen, Info } from "lucide-react";

export function OnboardingBanner() {
  return (
    <div className="mb-6 rounded-xl border border-teal-200 bg-teal-50/70 px-4 py-3.5 text-sm shadow-sm">
      <div className="flex gap-2.5">
        <Info className="h-4 w-4 text-teal-700 shrink-0 mt-0.5" />
        <div className="space-y-1.5 text-muted-foreground">
          <p>
            <strong className="text-foreground">Быстрая</strong> — без тяжёлого fuzz (~3–8 мин).{" "}
            <strong className="text-foreground">Полный</strong> — browser + active + fuzz.{" "}
            <strong className="text-foreground">Для бизнеса</strong> — оценка и шаги для владельца.
          </p>
          <p>
            Только сайты с разрешением на тест. Не понятно с чего начать — откройте{" "}
            <Link href="/help" className="inline-flex items-center gap-1 text-teal-800 font-medium hover:underline">
              <BookOpen className="h-3.5 w-3.5" /> инструкцию
            </Link>
            .
          </p>
        </div>
      </div>
    </div>
  );
}
