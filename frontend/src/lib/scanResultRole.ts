import type { ResultRole } from "@/lib/scanActivity";

export const RESULT_ROLE_LABELS: Record<
  ResultRole,
  { title: string; hint: string; border: string; titleClass: string }
> = {
  summary: {
    title: "Итог модуля",
    hint: "Сводка после завершения фазы — не один HTTP-ответ, а всё, что модуль собрал.",
    border: "border-emerald-500/40 bg-emerald-500/10",
    titleClass: "text-emerald-300",
  },
  progress: {
    title: "Параметры проверки",
    hint: "Что сейчас тестируется и прогресс. Это не ответ сервера — ответ ниже в «Ответ / вывод команды», если записан.",
    border: "border-sky-500/40 bg-sky-500/10",
    titleClass: "text-sky-300",
  },
  probe: {
    title: "Результат одной проверки",
    hint: "Одна точка (путь, заголовок, файл). Ответ сервера — в блоке «Ответ / вывод команды».",
    border: "border-violet-500/40 bg-violet-500/10",
    titleClass: "text-violet-300",
  },
  finding: {
    title: "Сводка находки",
    hint: "Детали одной находки; полный отчёт — во вкладке Findings.",
    border: "border-amber-500/40 bg-amber-500/10",
    titleClass: "text-amber-300",
  },
};
