import type { ScanOptions } from "@/lib/api";

export type RequirementAlert = {
  id: string;
  variant: "warning" | "info" | "success";
  title: string;
  body: string;
};

type ModulesLike = Record<string, boolean | string | undefined>;

export function collectRequirementAlerts(params: {
  modules: ModulesLike;
  methodology?: Record<string, boolean>;
  scanInstruction?: string;
  options: ScanOptions;
  threats?: Record<string, boolean>;
  secondRoleEnabled?: boolean;
  authEnabled?: boolean;
}): RequirementAlert[] {
  const {
    modules,
    methodology,
    scanInstruction,
    options,
    threats,
    secondRoleEnabled,
    authEnabled,
  } = params;
  const out: RequirementAlert[] = [];
  const reqs = options.module_requirements ?? {};

  const idorSelected = Boolean(threats?.idor || methodology?.idor);
  if (idorSelected && !(authEnabled && secondRoleEnabled)) {
    out.push({
      id: "need-second-role",
      variant: "warning",
      title: "IDOR / AuthZ: нужна вторая роль",
      body:
        "Cross-role IDOR и AuthZ playbooks не запустятся без двух аккаунтов. " +
        "Advanced → Authenticated scan → Second role (cross-role IDOR). " +
        "Иначе в Live будет coverage gap — зелёный отчёт по IDOR не означает «дыр нет».",
    });
  } else if (authEnabled && secondRoleEnabled) {
    out.push({
      id: "ok-second-role",
      variant: "success",
      title: "Multi-role AuthZ включён",
      body: "После crawl автоматически выполнятся cross-role IDOR и AuthZ playbooks (A→B).",
    });
  }

  if (threats?.xss && !modules.browser) {
    out.push({
      id: "browser-dom-xss",
      variant: "info",
      title: "DOM XSS: включите Browser",
      body:
        "Reflected/stored XSS идут в active; DOM sinks (hash/query/innerHTML) — только с модулем Browser (Playwright). Preset Full / Red.",
    });
  }

  for (const [modId, meta] of Object.entries(reqs)) {
    if (!modules[modId]) continue;
    if (meta.ok) {
      if (modId === "infra" && options.infra?.sandbox_available) {
        out.push({
          id: `ok-${modId}`,
          variant: "success",
          title: `Модуль «${options.modules[modId] ?? modId}»`,
          body: "Docker sandbox доступен — nmap / Metasploit aux могут выполняться.",
        });
      }
      continue;
    }
    const label = meta.label_ru ?? modId;
    out.push({
      id: `need-${modId}`,
      variant: "warning",
      title: `Включён модуль, нужен ${label}`,
      body: [meta.hint_ru, (meta as { message_ru?: string }).message_ru]
        .filter(Boolean)
        .join(" ") || meta.hint_ru || "",
    });
  }

  const nucleiReady =
    options.nuclei?.available ||
    options.infra?.sandbox_available ||
    Boolean(modules.infra);
  if (methodology?.nuclei && !nucleiReady) {
    out.push({
      id: "nuclei-phase",
      variant: "warning",
      title: "Фаза Nuclei в методологии",
      body:
        "Запустите Kali sandbox: docker compose -f docker-compose.red.yml up -d red-sandbox — nuclei выполнится в контейнере автоматически.",
    });
  }

  const ai = options.ai;
  if (ai?.configured && scanInstruction?.trim() && !ai.reachable) {
    out.push({
      id: "ai-instruction",
      variant: "warning",
      title: "Инструкция к скану — нужен AI (Ollama)",
      body: [
        "Поле Focus/instructions учитывается при AI-анализе после скана.",
        ai.hint_ru,
        `Функции: ${(ai.features_ru ?? []).join("; ")}.`,
      ]
        .filter(Boolean)
        .join(" "),
    });
  } else if (
    ai?.configured &&
    !ai.reachable &&
    (Boolean(scanInstruction?.trim()) || Boolean(modules.browser))
  ) {
    out.push({
      id: "ai-global",
      variant: "info",
      title: "AI (Ollama) сейчас недоступен",
      body: [
        "Сам скан (crawl, fuzz, credential_brute) пройдёт без AI.",
        ai.hint_ru,
        `Не будут работать: ${(ai.features_ru ?? []).slice(0, 3).join(", ")}.`,
      ]
        .filter(Boolean)
        .join(" "),
    });
  } else if (ai?.configured && ai.reachable && scanInstruction?.trim()) {
    out.push({
      id: "ai-ok",
      variant: "success",
      title: "AI доступен для инструкции к скану",
      body: `Провайдер ${ai.provider}, модель ${ai.model ?? "—"}.`,
    });
  }

  return out;
}

export function moduleChipNote(
  modId: string,
  enabled: boolean,
  options: ScanOptions
): string | undefined {
  if (!enabled) return undefined;
  const req = options.module_requirements?.[modId];
  if (!req) return undefined;
  if (req.ok) {
    if (modId === "infra") return "Docker: online";
    if (modId === "browser") return "Playwright: OK";
    return undefined;
  }
  return `Нужен: ${req.label_ru}`;
}

/** Alerts for an already-running scan from saved config. */
export function collectScanConfigAlerts(
  config: Record<string, unknown>,
  options: ScanOptions | null
): RequirementAlert[] {
  if (!options) return [];
  const modules: ModulesLike = {
    infra: Boolean(config.enable_infra),
    browser: Boolean(config.enable_browser),
  };
  return collectRequirementAlerts({
    modules,
    options,
    scanInstruction: String(config.scan_instruction ?? ""),
  });
}
