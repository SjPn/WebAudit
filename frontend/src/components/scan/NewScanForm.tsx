"use client";

import { useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Play, Zap, ShieldAlert, Search, Flame } from "lucide-react";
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
import { SCAN_PRESETS, type ScanPresetId } from "@/lib/scanPresets";
import { cn } from "@/lib/utils";

type ModulesState = {
  recon: boolean;
  dir_discovery: boolean;
  waf_detect: boolean;
  crawl: boolean;
  secrets: boolean;
  security: boolean;
  policy: boolean;
  api_checks: boolean;
  extended: boolean;
  active: boolean;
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
  security: true,
  policy: true,
  api_checks: true,
  extended: true,
  active: true,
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
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [secondRoleEnabled, setSecondRoleEnabled] = useState(false);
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
          e instanceof Error
            ? `${e.message} — offline defaults loaded. Start backend on :8000.`
            : "API unreachable — using defaults."
        );
      });
  };

  useEffect(() => {
    void loadOptions();
  }, []);

  const summary = useMemo(() => {
    const modCount = Object.entries(modules).filter(
      ([k, v]) => typeof v === "boolean" && v && !["safe_mode", "confirmed_only", "auth_enabled"].includes(k)
    ).length;
    const threatCount = Object.values(threats).filter(Boolean).length;
    const phaseCount = Object.values(methodology).filter(Boolean).length;
    return { modCount, threatCount, phaseCount };
  }, [modules, threats, methodology]);

  const applyPreset = (id: ScanPresetId) => {
    const p = SCAN_PRESETS.find((x) => x.id === id);
    if (!p) return;
    setPreset(id);
    setModules((m) => ({ ...m, ...p.modules }));
    if (p.confirmedOnly !== undefined) {
      setModules((m) => ({ ...m, confirmed_only: p.confirmedOnly! }));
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
  };

  useEffect(() => {
    const p = new URLSearchParams(window.location.search).get("preset");
    if (p === "red" || p === "quick" || p === "full" || p === "waf_safe") {
      applyPreset(p);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [options]);

  const toggleModule = (key: keyof ModulesState) => {
    setPreset(null);
    if (key === "auth_login_url" || key === "auth_username" || key === "auth_password" || key === "auth_bearer") return;
    setModules((m) => ({ ...m, [key]: !m[key as keyof ModulesState] }));
  };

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
      });
      router.push(`/scans/${scan.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to start scan");
      setLoading(false);
    }
  };

  const presetIcons = { quick: Zap, full: Search, waf_safe: ShieldAlert, red: Flame };

  return (
    <div className="space-y-6">
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {SCAN_PRESETS.map((p) => {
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

      <div className="glass-card p-6 space-y-5">
        <Label hint="Only test targets you own or have written permission to assess.">
          Target URL
        </Label>
        <Input
          className="font-mono"
          placeholder="https://example.com"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
        />

        <Label hint="Опционально — влияет на приоритеты AI-анализа после скана.">
          Focus / instructions
        </Label>
        <Textarea
          placeholder="e.g. Prioritize login, API /api/v1, ignore static assets"
          value={scanInstruction}
          onChange={(e) => setScanInstruction(e.target.value)}
        />

        {optionsError && (
          <Alert
            variant="warning"
            action={
              <button type="button" className="text-xs underline" onClick={() => void loadOptions()}>
                Retry
              </button>
            }
          >
            {optionsError}
          </Alert>
        )}

        <Tabs defaultValue="modules">
          <TabsList className="w-full grid grid-cols-3">
            <TabsTrigger value="modules">Modules ({summary.modCount})</TabsTrigger>
            <TabsTrigger value="threats">Threats ({summary.threatCount})</TabsTrigger>
            <TabsTrigger value="advanced">Advanced</TabsTrigger>
          </TabsList>

          <TabsContent value="modules">
            <SelectBar
              label="Scanner modules"
              onSelectAll={() => {
                setPreset(null);
                const keys = Object.keys(options.modules) as (keyof ModulesState)[];
                setModules((m) => {
                  const next = { ...m };
                  keys.forEach((k) => {
                    if (typeof next[k] === "boolean") (next as Record<string, boolean>)[k] = true;
                  });
                  return next;
                });
              }}
              onSelectNone={() => {
                setPreset(null);
                const keys = Object.keys(options.modules);
                setModules((m) => {
                  const next = { ...m };
                  keys.forEach((k) => {
                    if (typeof next[k as keyof ModulesState] === "boolean")
                      (next as Record<string, boolean>)[k] = false;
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
                />
              ))}
            </div>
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
              Confirmed only, авторизация, вторая роль (IDOR), фазы методологии (OOB, Nuclei — в Red
              preset).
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
                <ToggleChip
                  checked={secondRoleEnabled}
                  onChange={() => setSecondRoleEnabled((v) => !v)}
                  title="Second role (cross-role IDOR)"
                  description="Compare access between two accounts — CyberStrike / CAI BOLA pattern"
                />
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

      {error && <Alert variant="error">{error}</Alert>}

      <div className="sticky bottom-4 z-40 flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 glass-card p-4 border-primary/20">
        <p className="text-xs text-muted-foreground hidden sm:block">
          {summary.modCount} modules · {summary.threatCount} threats · {summary.phaseCount} phases
        </p>
        <Button
          size="lg"
          className="w-full sm:w-auto gap-2 shadow-lg shadow-primary/20"
          disabled={loading || url.length < 10}
          onClick={startScan}
        >
          {loading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" /> Starting…
            </>
          ) : (
            <>
              <Play className="h-4 w-4" /> Start security scan
            </>
          )}
        </Button>
      </div>
    </div>
  );
}
