"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Play, Zap, ShieldAlert, Search, Flame, ShieldCheck, FlaskConical } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ToggleChip, SelectBar } from "@/components/ui/ToggleChip";
import { Tooltip } from "@/components/ui/Tooltip";
import { THREAT_TOOLTIPS } from "@/lib/threatTooltips";
import { SectionHint } from "@/components/ui/InfoTip";
import { CollapsibleSection } from "@/components/ui/CollapsibleSection";
import { Alert } from "@/components/ui/Alert";
import { api, type ScanOptions } from "@/lib/api";
import {
  buildInitialMethodology,
  buildInitialThreats,
  DEFAULT_METHODOLOGY_PHASES,
  DEFAULT_SCAN_OPTIONS,
} from "@/lib/scanDefaults";
import { PRIMARY_PRESET_IDS, SCAN_PRESETS, type ScanPresetId } from "@/lib/scanPresets";
import { ModuleRequirementAlerts } from "@/components/scan/ModuleRequirementAlerts";
import { ScanReadinessPanel } from "@/components/scan/ScanReadinessPanel";
import { collectRequirementAlerts, moduleChipNote } from "@/lib/moduleRequirements";
import { cn } from "@/lib/utils";
import type { ScanReadiness } from "@/lib/api";
import { useUiMode } from "@/lib/uiMode";

type ModulesState = {
  recon: boolean;
  dir_discovery: boolean;
  waf_detect: boolean;
  crawl: boolean;
  secrets: boolean;
  cache_audit: boolean;
  security: boolean;
  policy: boolean;
  api_checks: boolean;
  extended: boolean;
  active: boolean;
  credential_brute: boolean;
  credential_wordlist: "top500" | "full";
  infra: boolean;
  fuzz: boolean;
  browser: boolean;
  safe_mode: boolean;
  confirmed_only: boolean;
  auth_enabled: boolean;
  auth_login_url: string;
  auth_username: string;
  auth_password: string;
  auth_bearer: string;
};

const DEFAULT_MODULES: ModulesState = {
  recon: true,
  dir_discovery: true,
  waf_detect: true,
  crawl: true,
  secrets: true,
  cache_audit: true,
  security: true,
  policy: true,
  api_checks: true,
  extended: true,
  active: true,
  credential_brute: false,
  credential_wordlist: "top500",
  infra: false,
  fuzz: true,
  browser: false,
  safe_mode: true,
  confirmed_only: false,
  auth_enabled: false,
  auth_login_url: "",
  auth_username: "",
  auth_password: "",
  auth_bearer: "",
};

export function NewScanForm() {
  const router = useRouter();
  const { isOwner } = useUiMode();
  const [options, setOptions] = useState<ScanOptions>(DEFAULT_SCAN_OPTIONS);
  const [optionsError, setOptionsError] = useState<string | null>(null);
  const [url, setUrl] = useState("https://");
  const [scanInstruction, setScanInstruction] = useState("");
  const [modules, setModules] = useState<ModulesState>(DEFAULT_MODULES);
  const [threats, setThreats] = useState<Record<string, boolean>>(() =>
    buildInitialThreats(DEFAULT_SCAN_OPTIONS.threat_types)
  );
  const [methodology, setMethodology] = useState<Record<string, boolean>>(() =>
    buildInitialMethodology(DEFAULT_METHODOLOGY_PHASES)
  );
  const [preset, setPreset] = useState<ScanPresetId | null>(null);
  const [presetConfig, setPresetConfig] = useState<Record<string, unknown>>({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secondRoleEnabled, setSecondRoleEnabled] = useState(false);
  const [readiness, setReadiness] = useState<ScanReadiness | null>(null);
  const [readinessLoading, setReadinessLoading] = useState(false);
  const [secondRole, setSecondRole] = useState({
    name: "user",
    login_url: "",
    username: "",
    password: "",
    bearer: "",
  });

  const phaseSource = options.methodology_phases ?? DEFAULT_METHODOLOGY_PHASES;
  const threatTooltips = options.threat_tooltips ?? THREAT_TOOLTIPS;

  const loadOptions = () => {
    setOptionsError(null);
    return api
      .getScanOptions()
      .then((opts) => {
        setOptions(opts);
        setThreats(buildInitialThreats(opts.threat_types));
        setMethodology(
          buildInitialMethodology(opts.methodology_phases ?? DEFAULT_METHODOLOGY_PHASES)
        );
      })
      .catch((e) => {
        setOptions(DEFAULT_SCAN_OPTIONS);
        setThreats(buildInitialThreats(DEFAULT_SCAN_OPTIONS.threat_types));
        setMethodology(buildInitialMethodology(DEFAULT_METHODOLOGY_PHASES));
        setOptionsError(
          e instanceof Error ? e.message : "API недоступен — проверьте uvicorn :8000 и F5."
        );
      });
  };

  useEffect(() => {
    void loadOptions().then(() => {
      const p = new URLSearchParams(window.location.search).get("preset") as ScanPresetId | null;
      const known = SCAN_PRESETS.some((x) => x.id === p);
      if (p && known) {
        applyPreset(p);
      } else {
        applyPreset(isOwner ? "smb" : "full_balanced");
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- apply once on mount / mode
  }, [isOwner]);

  const summary = useMemo(() => {
    const modCount = Object.entries(modules).filter(
      ([k, v]) => typeof v === "boolean" && v && !["safe_mode", "confirmed_only", "auth_enabled"].includes(k)
    ).length;
    const threatCount = Object.values(threats).filter(Boolean).length;
    const phaseCount = Object.values(methodology).filter(Boolean).length;
    return { modCount, threatCount, phaseCount };
  }, [modules, threats, methodology]);

  const requirementAlerts = useMemo(
    () =>
      collectRequirementAlerts({
        modules,
        methodology,
        scanInstruction,
        options,
        threats,
        secondRoleEnabled,
        authEnabled: modules.auth_enabled,
      }),
    [modules, methodology, scanInstruction, options, threats, secondRoleEnabled]
  );

  const applyPreset = (id: ScanPresetId) => {
    const p = SCAN_PRESETS.find((x) => x.id === id);
    if (!p) return;
    setPreset(id);
    setPresetConfig(p.config || {});
    setModules((m) => ({ ...m, ...p.modules }));
    if (p.confirmedOnly !== undefined) {
      setModules((m) => ({ ...m, confirmed_only: p.confirmedOnly! }));
    }
    if (p.credential_wordlist) {
      setModules((m) => ({ ...m, credential_wordlist: p.credential_wordlist! }));
    }
    if (p.threats) {
      const next: Record<string, boolean> = {};
      Object.keys(options.threat_types).forEach((k) => {
        next[k] = p.threats!.includes(k);
      });
      setThreats(next);
    } else {
      const next: Record<string, boolean> = {};
      Object.keys(options.threat_types).forEach((k) => (next[k] = true));
      setThreats(next);
    }
    if (p.methodologyAll) {
      const next: Record<string, boolean> = {};
      Object.keys(phaseSource).forEach((k) => (next[k] = true));
      setMethodology(next);
    }
    if (p.requireSecondRole) {
      setSecondRoleEnabled(true);
      setModules((m) => ({ ...m, auth_enabled: true, browser: true }));
    }
  };

  const toggleModule = (key: keyof ModulesState) => {
    setPreset(null);
    setPresetConfig({});
    if (key === "auth_login_url" || key === "auth_username" || key === "auth_password" || key === "auth_bearer") return;
    setModules((m) => ({ ...m, [key]: !m[key as keyof ModulesState] }));
  };

  useEffect(() => {
    const threat_types = Object.entries(threats)
      .filter(([, v]) => v)
      .map(([k]) => k);
    const auth_roles =
      modules.auth_enabled && secondRoleEnabled
        ? [
            {
              name: "primary",
              username: modules.auth_username || null,
              password: modules.auth_password || null,
              bearer: modules.auth_bearer || null,
            },
            {
              name: secondRole.name || "secondary",
              username: secondRole.username || null,
              password: secondRole.password || null,
              bearer: secondRole.bearer || null,
            },
          ]
        : [];
    const assurance_mode = Boolean(presetConfig.assurance_mode) || preset === "assurance";
    let cancelled = false;
    const t = setTimeout(() => {
      setReadinessLoading(true);
      api
        .postScanReadiness({
          modules: modules as unknown as Record<string, unknown>,
          threat_types,
          auth_roles,
          config: presetConfig,
          assurance_mode,
        })
        .then((r) => {
          if (!cancelled) setReadiness(r);
        })
        .catch(() => {
          if (!cancelled) setReadiness(null);
        })
        .finally(() => {
          if (!cancelled) setReadinessLoading(false);
        });
    }, 400);
    return () => {
      cancelled = true;
      clearTimeout(t);
    };
  }, [modules, threats, secondRoleEnabled, secondRole, presetConfig, preset]);

  const startScan = async () => {
    setError(null);
    setLoading(true);
    try {
      const threat_types = Object.entries(threats)
        .filter(([, v]) => v)
        .map(([k]) => k);
      if (threat_types.length === 0) {
        setError("Choose at least one threat type in the Threats tab.");
        setLoading(false);
        return;
      }
      const phaseKeys = Object.keys(phaseSource);
      const selectedPhases = phaseKeys.filter((k) => methodology[k]);
      if (selectedPhases.length === 0) {
        setError("Choose at least one methodology phase in Advanced.");
        setLoading(false);
        return;
      }
      const methodology_phases =
        selectedPhases.length === phaseKeys.length ? null : selectedPhases;

      const auth_roles =
        modules.auth_enabled && secondRoleEnabled
          ? [
              {
                name: "primary",
                login_url: modules.auth_login_url || null,
                username: modules.auth_username || null,
                password: modules.auth_password || null,
                bearer: modules.auth_bearer || null,
              },
              {
                name: secondRole.name || "secondary",
                login_url: secondRole.login_url || modules.auth_login_url || null,
                username: secondRole.username || null,
                password: secondRole.password || null,
                bearer: secondRole.bearer || null,
              },
            ].filter(
              (r) => r.bearer || (r.username && r.password) || (r.login_url && r.username)
            )
          : null;

      const assurance_mode = Boolean(presetConfig.assurance_mode) || preset === "assurance";
      if (assurance_mode) {
        if (!modules.browser) {
          setError("Client assurance: включите Browser (DOM XSS).");
          setLoading(false);
          return;
        }
        if (!auth_roles || auth_roles.length < 2) {
          setError(
            "Client assurance: нужны Auth + Second role с заполненными логинами (2 аккаунта)."
          );
          setLoading(false);
          return;
        }
      }
      if (threats.idor && (!auth_roles || auth_roles.length < 2)) {
        setError(
          "IDOR выбран без второй роли — AuthZ почти не проверится. Включите Second role или снимите IDOR."
        );
        setLoading(false);
        return;
      }

      const scan = await api.quickScan({
        url,
        scan_instruction: scanInstruction.trim() || null,
        methodology_phases,
        modules: {
          ...modules,
          auth_login_url: modules.auth_login_url || null,
          auth_username: modules.auth_username || null,
          auth_password: modules.auth_password || null,
          auth_bearer: modules.auth_bearer || null,
        },
        threat_types,
        auth_roles: auth_roles && auth_roles.length >= 2 ? auth_roles : null,
        config: Object.keys(presetConfig).length ? presetConfig : undefined,
      });
      router.push(`/scans/${scan.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to start scan");
      setLoading(false);
    }
  };

  const presetIcons: Record<ScanPresetId, typeof Zap> = {
    quick: Zap,
    full: Search,
    full_balanced: Search,
    waf_safe: ShieldAlert,
    red: Flame,
    lab: FlaskConical,
    assurance: ShieldCheck,
    smb: ShieldCheck,
  };

  const primaryPresets = SCAN_PRESETS.filter((p) => PRIMARY_PRESET_IDS.includes(p.id));
  const extraPresets = SCAN_PRESETS.filter((p) => !PRIMARY_PRESET_IDS.includes(p.id));

  return (
    <div className="space-y-6">
      <div className="glass-card p-6 space-y-5">
        <div>
          <p className="text-xs uppercase tracking-wide text-muted-foreground mb-1">Шаг 1</p>
          <Label hint="Только сайты, которыми вы владеете или на которые есть письменное разрешение.">
            Адрес сайта
          </Label>
        </div>
        <Input
          className="font-mono"
          placeholder="https://example.com"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />

        <div className="space-y-2">
          <p className="text-xs uppercase tracking-wide text-muted-foreground">Шаг 2 — тип проверки</p>
          <div className="grid sm:grid-cols-3 gap-3">
            {primaryPresets.map((p) => {
              const Icon = presetIcons[p.id];
              const active = preset === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => applyPreset(p.id)}
                  className={cn(
                    "glass-card p-4 text-left transition-all focus-ring w-full",
                    active && "ring-2 ring-primary/50 border-primary/40"
                  )}
                >
                  <Icon className={cn("h-5 w-5 mb-2", active ? "text-primary" : "text-muted-foreground")} />
                  <p className="font-medium text-sm">{p.title}</p>
                  <p className="text-xs text-muted-foreground mt-1 leading-relaxed">{p.description}</p>
                </button>
              );
            })}
          </div>
          <p className="text-xs text-muted-foreground">
            Выбрано: <strong>{SCAN_PRESETS.find((x) => x.id === preset)?.title || "—"}</strong>
            {isOwner ? " · для владельца удобнее «Для бизнеса» или «Быстрая проверка»." : null}
          </p>
        </div>

        {optionsError && (
          <Alert
            variant="warning"
            action={
              <button type="button" className="text-xs underline" onClick={() => void loadOptions()}>
                Повторить
              </button>
            }
          >
            {optionsError}
          </Alert>
        )}

        <div className="space-y-2">
          <p className="text-xs uppercase tracking-wide text-muted-foreground">Шаг 3</p>
          <Button
            size="lg"
            className="w-full sm:w-auto gap-2 shadow-lg shadow-primary/20"
            disabled={loading || url.length < 10}
            onClick={startScan}
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" /> Запуск…
              </>
            ) : (
              <>
                <Play className="h-4 w-4" /> Запустить проверку
              </>
            )}
          </Button>
        </div>
      </div>

      <CollapsibleSection
        title="Расширенные настройки"
        description="Логин, модули, типы атак — только если нужно"
        badge="optional"
      >
        <div className="space-y-6">
          {!isOwner ? (
            <div className="space-y-2">
              <p className="text-xs font-medium text-muted-foreground">Ещё пресеты</p>
              <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-3">
                {extraPresets.map((p) => {
                  const Icon = presetIcons[p.id];
                  const active = preset === p.id;
                  return (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => applyPreset(p.id)}
                      className={cn(
                        "glass-card p-3 text-left transition-all focus-ring w-full",
                        active && "ring-2 ring-primary/50 border-primary/40"
                      )}
                    >
                      <Icon className={cn("h-4 w-4 mb-1", active ? "text-primary" : "text-muted-foreground")} />
                      <p className="font-medium text-sm">{p.title}</p>
                      <p className="text-[11px] text-muted-foreground mt-0.5 leading-relaxed">{p.description}</p>
                    </button>
                  );
                })}
              </div>
            </div>
          ) : null}

        <Label hint="Опционально — для AI-анализа после скана нужен Ollama (см. предупреждения ниже).">
          Focus / instructions
        </Label>
        <Textarea
          placeholder="e.g. Prioritize login, API /api/v1, ignore static assets"
          value={scanInstruction}
          onChange={(e) => setScanInstruction(e.target.value)}
        />

        <Tabs defaultValue="modules">
          <TabsList className="w-full grid grid-cols-3">
            <TabsTrigger value="modules">Modules ({summary.modCount})</TabsTrigger>
            <TabsTrigger value="threats">Threats ({summary.threatCount})</TabsTrigger>
            <TabsTrigger value="advanced">Advanced</TabsTrigger>
          </TabsList>

          <TabsContent value="modules">
            <ModuleRequirementAlerts alerts={requirementAlerts} />
            <ScanReadinessPanel
              readiness={readiness}
              loading={readinessLoading}
              onApplyBrowser={() => setModules((m) => ({ ...m, browser: true }))}
              onApplySecondRole={() => {
                setSecondRoleEnabled(true);
                setModules((m) => ({ ...m, auth_enabled: true }));
              }}
            />
            <SelectBar
              label="Scanner modules"
              onSelectAll={() => {
                setPreset(null);
                setPresetConfig({});
                const keys = Object.keys(options.modules) as (keyof ModulesState)[];
                setModules((m) => {
                  const next = { ...m };
                  keys.forEach((k) => {
                    if (typeof next[k] === "boolean")
                      (next as unknown as Record<string, boolean>)[k] = true;
                  });
                  return next;
                });
              }}
              onSelectNone={() => {
                setPreset(null);
                setPresetConfig({});
                const keys = Object.keys(options.modules);
                setModules((m) => {
                  const next = { ...m };
                  keys.forEach((k) => {
                    if (typeof next[k as keyof ModulesState] === "boolean")
                      (next as unknown as Record<string, boolean>)[k] = false;
                  });
                  return next;
                });
              }}
            />
            <div className="grid sm:grid-cols-2 gap-2">
              {Object.entries(options.modules).map(([key, label]) => (
                <ToggleChip
                  key={key}
                  checked={!!modules[key as keyof ModulesState]}
                  onChange={() => toggleModule(key as keyof ModulesState)}
                  title={key.replace(/_/g, " ")}
                  description={label}
                  statusNote={moduleChipNote(
                    key,
                    !!modules[key as keyof ModulesState],
                    options
                  )}
                />
              ))}
            </div>
            {modules.credential_brute && (
              <div className="mt-4 rounded-lg border border-border/60 bg-muted/20 p-4 space-y-3">
                <p className="text-sm font-medium">Словарь для login spray</p>
                <p className="text-xs text-muted-foreground leading-relaxed">
                  Топ-500 — до ~500 попыток входа на форму (топ пароли × до 10 логинов), не 75k.
                  Полный — до ~10k паролей × сотни логинов; при safe_mode выкл — часы на форму.
                </p>
                <div className="flex flex-col sm:flex-row gap-2">
                  <button
                    type="button"
                    onClick={() =>
                      setModules((m) => ({ ...m, credential_wordlist: "top500" }))
                    }
                    className={cn(
                      "flex-1 rounded-md border px-3 py-2 text-left text-sm transition-colors",
                      modules.credential_wordlist === "top500"
                        ? "border-primary bg-primary/10"
                        : "border-border hover:bg-muted/40"
                    )}
                  >
                    <span className="font-medium">Топ-500 (рекомендуется)</span>
                    <span className="block text-xs text-muted-foreground mt-0.5">
                      users-top150 × passwords-top500
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      setModules((m) => ({ ...m, credential_wordlist: "full" }))
                    }
                    className={cn(
                      "flex-1 rounded-md border px-3 py-2 text-left text-sm transition-colors",
                      modules.credential_wordlist === "full"
                        ? "border-primary bg-primary/10"
                        : "border-border hover:bg-muted/40"
                    )}
                  >
                    <span className="font-medium">Полный словарь (~10k)</span>
                    <span className="block text-xs text-muted-foreground mt-0.5">
                      user.txt × passwords.txt
                    </span>
                  </button>
                </div>
                {options.credential_wordlists?.analysis_summary?.top20_passwords && (
                  <details className="text-xs text-muted-foreground">
                    <summary className="cursor-pointer text-foreground/80">
                      Топ-20 паролей по анализу утечек
                    </summary>
                    <p className="mt-2 font-mono leading-relaxed">
                      {options.credential_wordlists.analysis_summary.top20_passwords
                        .slice(0, 10)
                        .map((x) => x.password)
                        .join(", ")}
                      …
                    </p>
                  </details>
                )}
              </div>
            )}
          </TabsContent>

          <TabsContent value="threats">
            <p className="text-xs text-muted-foreground mb-2">
              Наведи курсор на тип атаки — краткое описание.
            </p>
            <SelectBar
              label="Attack types"
              onSelectAll={() => {
                const next: Record<string, boolean> = {};
                Object.keys(options.threat_types).forEach((k) => (next[k] = true));
                setThreats(next);
              }}
              onSelectNone={() => {
                const next: Record<string, boolean> = {};
                Object.keys(options.threat_types).forEach((k) => (next[k] = false));
                setThreats(next);
              }}
            />
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-2">
              {Object.entries(options.threat_types).map(([key, label]) => (
                <Tooltip key={key} content={threatTooltips[key] ?? label}>
                  <ToggleChip
                    compact
                    checked={!!threats[key]}
                    onChange={() => setThreats((t) => ({ ...t, [key]: !t[key] }))}
                    title={key}
                    description={label}
                  />
                </Tooltip>
              ))}
            </div>
          </TabsContent>

          <TabsContent value="advanced" className="space-y-4">
            <SectionHint>
              Confirmed only, авторизация, вторая роль (IDOR/AuthZ), фазы методологии (OOB, Nuclei —
              в Red preset). Без второй роли IDOR не проверяется — в Live будет coverage gap.
            </SectionHint>
            <ToggleChip
              checked={modules.confirmed_only}
              onChange={() => toggleModule("confirmed_only")}
              title="Confirmed findings only"
              description="Hide unverified fuzz results after the verification pass"
            />
            <ToggleChip
              checked={modules.auth_enabled}
              onChange={() => toggleModule("auth_enabled")}
              title="Authenticated scan"
              description="Login or bearer token before crawling"
            />
            {modules.auth_enabled && (
              <div className="space-y-3 pl-1">
                <p className="text-xs text-muted-foreground">Primary role (used for crawl &amp; fuzz)</p>
                <div className="grid sm:grid-cols-2 gap-3">
                <Input
                  placeholder="Login URL"
                  value={modules.auth_login_url}
                  onChange={(e) => setModules((m) => ({ ...m, auth_login_url: e.target.value }))}
                />
                <Input
                  placeholder="Bearer token"
                  value={modules.auth_bearer}
                  onChange={(e) => setModules((m) => ({ ...m, auth_bearer: e.target.value }))}
                />
                <Input
                  placeholder="Username"
                  value={modules.auth_username}
                  onChange={(e) => setModules((m) => ({ ...m, auth_username: e.target.value }))}
                />
                <Input
                  type="password"
                  placeholder="Password"
                  value={modules.auth_password}
                  onChange={(e) => setModules((m) => ({ ...m, auth_password: e.target.value }))}
                />
                </div>
                <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 space-y-3">
                  <ToggleChip
                    checked={secondRoleEnabled}
                    onChange={() => setSecondRoleEnabled((v) => !v)}
                    title="Second role (cross-role IDOR + AuthZ)"
                    description="Обязательно для BOLA: два аккаунта → автозапуск IDOR и /api/users/{id} A→B replay"
                  />
                  {!secondRoleEnabled && threats.idor && (
                    <p className="text-xs text-amber-200/90">
                      Threat «IDOR» выбран, но вторая роль выкл. — проверка AuthZ будет пропущена.
                    </p>
                  )}
                  {secondRoleEnabled && (
                    <div className="grid sm:grid-cols-2 gap-3 border-l-2 border-primary/30 pl-3">
                      <Input
                        placeholder="Role name (e.g. user)"
                        value={secondRole.name}
                        onChange={(e) => setSecondRole((r) => ({ ...r, name: e.target.value }))}
                      />
                      <Input
                        placeholder="Bearer (optional)"
                        value={secondRole.bearer}
                        onChange={(e) => setSecondRole((r) => ({ ...r, bearer: e.target.value }))}
                      />
                      <Input
                        placeholder="Username"
                        value={secondRole.username}
                        onChange={(e) => setSecondRole((r) => ({ ...r, username: e.target.value }))}
                      />
                      <Input
                        type="password"
                        placeholder="Password"
                        value={secondRole.password}
                        onChange={(e) => setSecondRole((r) => ({ ...r, password: e.target.value }))}
                      />
                    </div>
                  )}
                </div>
              </div>
            )}

            <CollapsibleSection
              title="Methodology phases"
              description={`${summary.phaseCount} of ${Object.keys(phaseSource).length} selected`}
              badge="optional"
            >
              <SelectBar
                onSelectAll={() => {
                  const next: Record<string, boolean> = {};
                  Object.keys(phaseSource).forEach((k) => (next[k] = true));
                  setMethodology(next);
                }}
                onSelectNone={() => {
                  const next: Record<string, boolean> = {};
                  Object.keys(phaseSource).forEach((k) => (next[k] = false));
                  setMethodology(next);
                }}
              />
              <div className="grid sm:grid-cols-2 gap-2 max-h-56 overflow-y-auto">
                {Object.entries(phaseSource).map(([key, label]) => (
                  <Tooltip key={key} content={label}>
                    <ToggleChip
                      compact
                      checked={!!methodology[key]}
                      onChange={() => setMethodology((m) => ({ ...m, [key]: !m[key] }))}
                      title={key}
                      description={label}
                    />
                  </Tooltip>
                ))}
              </div>
            </CollapsibleSection>
          </TabsContent>
        </Tabs>
        </div>
      </CollapsibleSection>

      {requirementAlerts.some((a) => a.variant === "warning") && (
        <ModuleRequirementAlerts
          alerts={requirementAlerts.filter((a) => a.variant === "warning")}
        />
      )}

      {error && <Alert variant="error">{error}</Alert>}
    </div>
  );
}
