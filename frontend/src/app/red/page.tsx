"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { redApi, type RedEngagement, type RedModuleGroup } from "@/lib/redApi";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Alert } from "@/components/ui/Alert";
import { ExternalLink, Shield } from "lucide-react";
import { SectionHint } from "@/components/ui/InfoTip";

function isValidTargetUrl(url: string): boolean {
  try {
    const u = new URL(url);
    return (u.protocol === "http:" || u.protocol === "https:") && u.hostname.includes(".");
  } catch {
    return false;
  }
}

export default function RedTeamPage() {
  const [groups, setGroups] = useState<RedModuleGroup[]>([]);
  const [target, setTarget] = useState("https://");
  const [objective, setObjective] = useState(
    "Authorized web pentest: recon, WEBAUDIT DAST, nuclei, report."
  );
  const [authText, setAuthText] = useState("");
  const [engagements, setEngagements] = useState<RedEngagement[]>([]);
  const [active, setActive] = useState<RedEngagement | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [autoLoading, setAutoLoading] = useState(false);
  const [scanPreset, setScanPreset] = useState<"quick" | "full" | "red">("red");
  const [redOk, setRedOk] = useState<boolean | null>(null);

  const targetOk = isValidTargetUrl(target);

  const load = () => {
    redApi.listEngagements().then(setEngagements).catch(() => {});
  };

  useEffect(() => {
    redApi.modules().then((r) => setGroups(r.groups)).catch(() => {});
    redApi.health().then(() => setRedOk(true)).catch(() => setRedOk(false));
    load();
  }, []);

  useEffect(() => {
    if (!active?.id || active.status !== "running") return;
    const t = setInterval(async () => {
      try {
        const e = await redApi.getEngagement(active.id);
        setActive(e);
        if (e.status !== "running") load();
      } catch {
        /* keep polling */
      }
    }, 3000);
    return () => clearInterval(t);
  }, [active?.id, active?.status]);

  const startAutonomous = async () => {
    setError(null);
    if (!targetOk) {
      setError("Укажите полный URL цели (https://example.com).");
      return;
    }
    setAutoLoading(true);
    try {
      const res = await redApi.startAutonomous({
        target,
        objective,
        authorization_text: authText || undefined,
        scan_preset: scanPreset,
      });
      const e = await redApi.getEngagement(res.id);
      setActive(e);
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to start autonomous");
    } finally {
      setAutoLoading(false);
    }
  };

  const start = async () => {
    setError(null);
    if (!targetOk) {
      setError("Укажите полный URL цели (https://example.com).");
      return;
    }
    setLoading(true);
    try {
      const res = await redApi.startEngagement({
        target,
        objective,
        authorization_text: authText || undefined,
      });
      const e = await redApi.getEngagement(res.id);
      setActive(e);
      load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to start");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-red-400 flex items-center gap-2">
          <Shield className="h-6 w-6" /> Red team
        </h1>
        <p className="text-sm text-muted-foreground mt-1">
          Xalgorix + CyberStrike + CAI — один backend. Наведи на модуль и пункт меню.
        </p>
      </div>

      <SectionHint>
        Обычный DAST — New scan или «Red team DAST-скан». Sandbox нужен только для follow-up
        nmap/nuclei/ffuf, не для самого WEBAUDIT-скана.
      </SectionHint>

      {redOk === false && (
        <Alert variant="warning">
          Red API недоступен. Запусти backend — маршруты на <code>/api/v1/red/*</code>.
        </Alert>
      )}

      <Alert variant="destructive">Только авторизованное тестирование.</Alert>

      {error ? <Alert variant="destructive">{error}</Alert> : null}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Цель</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <Label>Target URL</Label>
            <Input value={target} onChange={(e) => setTarget(e.target.value)} placeholder="https://example.com" />
            {!targetOk && target.length > 8 ? (
              <p className="text-xs text-destructive mt-1">Нужен полный URL с доменом.</p>
            ) : null}
          </div>
          <div>
            <Label>Objective</Label>
            <Textarea value={objective} onChange={(e) => setObjective(e.target.value)} rows={2} />
          </div>
          <div>
            <Label>Authorization (необязательно)</Label>
            <Textarea
              value={authText}
              onChange={(e) => setAuthText(e.target.value)}
              rows={2}
              placeholder="Заметка для отчёта / агента — можно оставить пустым"
            />
          </div>
        </CardContent>
      </Card>

      <Card className="border-amber-500/30 bg-amber-500/5">
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Что такое sandbox?</CardTitle>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground space-y-2 leading-relaxed">
          <p>
            <strong className="text-foreground">Sandbox</strong> — Docker{" "}
            <code className="text-xs">webaudit-red-sandbox</code> (Kali: nmap, nuclei, ffuf). Phase A
            работает <em>без</em> sandbox для DAST; sandbox только для follow-up.
          </p>
          <p className="text-xs">
            <code className="text-foreground">docker compose -f docker-compose.red.yml up -d red-sandbox</code>
          </p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Модули</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {groups.map((g) => (
            <div key={g.id}>
              <p className="text-xs font-medium text-muted-foreground uppercase mb-2">{g.title}</p>
              <ul className="grid sm:grid-cols-2 gap-2">
                {g.items.map((item) => (
                  <li key={item.id}>
                    <Link
                      href={item.route}
                      className="flex items-center justify-between gap-2 rounded-lg border border-border/60 px-3 py-2 text-sm hover:border-primary/40 transition-colors"
                    >
                      <span>{item.title}</span>
                      <ExternalLink className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    </Link>
                    {item.hint ? (
                      <p className="text-xs text-muted-foreground mt-0.5 pl-1">{item.hint}</p>
                    ) : null}
                  </li>
                ))}
              </ul>
            </div>
          ))}
          <Button asChild variant="default" className="w-full sm:w-auto">
            <Link href="/?preset=red">Новый Red team DAST-скан</Link>
          </Button>
        </CardContent>
      </Card>

      <Card id="autonomous" className="border-primary/40">
        <CardHeader>
          <CardTitle className="text-base">Autonomous engagement (Phase A)</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground leading-relaxed">
            Запускает WEBAUDIT-скан через <code className="text-xs">POST /api/v1/scans/quick</code>,
            опрашивает progress/findings/events, follow-up по правилам, затем{" "}
            <strong>FINAL REPORT</strong> в transcript. Preset <strong>red</strong> может идти{" "}
            <strong>30–60+ мин</strong> — смотри блок Active и ссылку Open scan.
          </p>
          <div>
            <Label>Scan preset</Label>
            <select
              className="w-full h-10 rounded-md border border-border bg-background px-3 text-sm"
              value={scanPreset}
              onChange={(e) => setScanPreset(e.target.value as "quick" | "full" | "red")}
            >
              <option value="red">Red team DAST (full + OOB/Nuclei) — долго</option>
              <option value="full">Full audit</option>
              <option value="quick">Quick check — быстрее</option>
            </select>
          </div>
          <Button
            onClick={startAutonomous}
            disabled={autoLoading || loading || !targetOk}
            className="w-full sm:w-auto"
          >
            {autoLoading ? "Starting…" : "Start autonomous"}
          </Button>
        </CardContent>
      </Card>

      <Card id="agent">
        <CardHeader>
          <CardTitle className="text-base">AI Red Agent (interactive, CAI-style)</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">
            ReAct-агент с инструментами; нужен sandbox для shell-команд.
          </p>
          <Button onClick={start} disabled={loading || autoLoading || !targetOk}>
            {loading ? "Starting…" : "Start agent engagement"}
          </Button>
        </CardContent>
      </Card>

      {active ? (
        <Card>
          <CardHeader>
            <CardTitle className="text-base flex flex-wrap items-center gap-2">
              <span>
                Active: {active.id.slice(0, 8)}… — {active.status}
                {active.mode === "autonomous" ? " (autonomous)" : ""}
              </span>
              {active.scan_id ? (
                <Link href={`/scans/${active.scan_id}`} className="text-xs text-primary hover:underline">
                  Open scan →
                </Link>
              ) : null}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 max-h-96 overflow-y-auto text-xs font-mono">
            {active.status === "running" && (active.transcript?.length ?? 0) < 2 ? (
              <p className="text-muted-foreground text-sm font-sans">
                Ожидание… Скан может стартовать несколько секунд. Обновление каждые 3 с.
              </p>
            ) : null}
            {(active.transcript || []).map((line, i) => (
              <div key={i} className="border-b border-border/40 py-1 whitespace-pre-wrap">
                {line}
              </div>
            ))}
            {active.error ? (
              <p className="text-destructive font-sans text-sm">{active.error}</p>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      {engagements.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Past engagements</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-2 text-sm">
              {engagements.map((e) => (
                <li key={e.id}>
                  <button
                    type="button"
                    className="w-full flex justify-between gap-2 text-left hover:text-primary"
                    onClick={() => redApi.getEngagement(e.id).then(setActive)}
                  >
                    <span className="truncate">{e.target}</span>
                    <span className="text-muted-foreground shrink-0">
                      {e.status}
                      {e.mode === "autonomous" ? " · auto" : ""}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
