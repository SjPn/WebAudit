/** User-facing hints (RU) — tooltips and short help across the UI. */

export const NAV_HINTS: Record<string, string> = {
  "/": "Новый скан: URL, пресеты, модули и типы атак.",
  "/targets": "Список разрешённых целей. Подтверди authorization перед тестом.",
  "/findings": "Все уязвимости по всем сканам с фильтрами.",
  "/red": "Продвинутые модули: OOB, Nuclei, AI-агент, sandbox.",
};

export const SCAN_TOOLBAR_HINTS = {
  ai: "Пост-анализ findings через LLM. В .env: AI_PROVIDER=ollama или openai.",
  pdf: "PDF: findings, AI, полный журнал шагов скана (команды, ответы, анализ).",
};

export const SCAN_TAB_HINTS: Record<string, string> = {
  findings: "Список уязвимостей — клик для деталей, MITRE/OWASP.",
  live: "Журнал на всю ширину; фильтр модулей и разбор события — ниже.",
  http: "Запросы и ответы с payload для воспроизведения.",
  endpoints: "Найденные URL и методы.",
  ai: "Заметки AI-агентов и статус анализа.",
};

export const TARGETS_HINTS = {
  add: "Добавь домен/URL в allowlist. Только свои или с письменным разрешением.",
  acknowledge:
    "Юридическое подтверждение: минимум 20 символов текста о разрешении на тест.",
  authorized: "Цель можно сканировать. Без этого quick scan может быть ограничен.",
};

