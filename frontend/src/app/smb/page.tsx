"use client";

import { Suspense, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { api, type SmbHealth } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Alert } from "@/components/ui/Alert";
import { ScoreRing } from "@/components/ui/ScoreRing";
import { cn } from "@/lib/utils";

export default function SmbPage() {
  return (
    <Suspense fallback={<div className="p-6 text-sm text-muted-foreground">Загрузка…</div>}>
      <SmbPageInner />
    </Suspense>
  );
}

function SmbPageInner() {
  const router = useRouter();
  const params = useSearchParams();
  const scanFromUrl = params.get("scan") || "";

  const [url, setUrl] = useState("https://");
  const [loginUrl, setLoginUrl] = useState("");
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [user2, setUser2] = useState("");
  const [pass2, setPass2] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scanId, setScanId] = useState(scanFromUrl);
  const [health, setHealth] = useState<SmbHealth | null>(null);
  const [sealHtml, setSealHtml] = useState<string | null>(null);
  const [monitors, setMonitors] = useState<Awaited<ReturnType<typeof api.listSmbMonitors>>>([]);

  async function refreshHealth(id: string) {
    try {
      const h = await api.getSmbHealth(id, true);
      setHealth(h);
      const seal = await api.getSmbSeal(id);
      setSealHtml(seal.html_snippet || null);
    } catch {
      setHealth(null);
    }
  }

  useEffect(() => {
    if (scanFromUrl) {
      setScanId(scanFromUrl);
      void refreshHealth(scanFromUrl);
    }
    api.listSmbMonitors().then(setMonitors).catch(() => setMonitors([]));
  }, [scanFromUrl]);

  async function startWizard() {
    setError(null);
    setBusy(true);
    try {
      const res = await api.smbWizardStart({
        url,
        authorization_note: "SMB self-check — владелец/уполномоченный",
        login_url: loginUrl || undefined,
        username: user || undefined,
        password: pass || undefined,
        second_username: user2 || undefined,
        second_password: pass2 || undefined,
      });
      setScanId(res.scan_id);
      router.push(`/scans/${res.scan_id}?tab=live`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Не удалось запустить проверку");
    } finally {
      setBusy(false);
    }
  }

  async function enableMonitor() {
    if (!health?.target_id) return;
    try {
      await api.createSmbMonitor({
        target_id: health.target_id,
        interval_hours: 168,
      });
      setMonitors(await api.listSmbMonitors());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Не удалось включить мониторинг");
    }
  }

  const score = health?.health_score ?? null;
  const apiBase = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  return (
    <div className="max-w-3xl mx-auto space-y-8 py-6 px-4 animate-fade-in">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Для бизнеса</h1>
        <p className="text-sm text-muted-foreground mt-1 leading-relaxed">
          Понятный срез безопасности: оценка, 3 шага «что сделать», опционально бейдж
          «достаточно защищён». Не заменяет полный пентест, но даёт ясный статус сайта.
        </p>
        <p className="text-xs text-muted-foreground mt-2">
          Нужна пошаговая инструкция?{" "}
          <Link href="/help" className="text-teal-800 font-medium hover:underline">
            Открыть справку
          </Link>
        </p>
      </div>

      <section className="rounded-xl border border-teal-200/80 p-5 space-y-3 bg-teal-50/60 shadow-soft">
        <h2 className="text-sm font-semibold text-teal-950">Что именно проверяем</h2>
        <ul className="text-xs text-muted-foreground space-y-1.5 list-disc pl-4">
          <li>Страницы, формы и типичные уязвимости (XSS, SQL, открытые редиректы).</li>
          <li>Заголовки HTTPS/безопасности, cookies, утечки ключей в коде.</li>
          <li>Админки CMS, слабые пароли (короткий список), признаки malware.</li>
          <li>Только сайты, которыми вы владеете или на которые есть письменное разрешение.</li>
        </ul>
      </section>

      <section className="rounded-xl border border-border p-5 space-y-4 bg-card shadow-soft">
        <h2 className="font-semibold">Запустить проверку</h2>
        <p className="text-xs text-muted-foreground">
          Адрес обязателен. Логин — если нужно проверить кабинет «изнутри» (иначе остаётся
          внешний срез).
        </p>
        <div className="space-y-3">
          <div>
            <Label>Адрес сайта</Label>
            <Input className="font-mono" value={url} onChange={(e) => setUrl(e.target.value)} />
          </div>
          <div className="grid sm:grid-cols-3 gap-2">
            <div>
              <Label>Страница входа</Label>
              <Input
                value={loginUrl}
                onChange={(e) => setLoginUrl(e.target.value)}
                placeholder="/wp-login.php"
              />
            </div>
            <div>
              <Label>Логин</Label>
              <Input value={user} onChange={(e) => setUser(e.target.value)} />
            </div>
            <div>
              <Label>Пароль</Label>
              <Input type="password" value={pass} onChange={(e) => setPass(e.target.value)} />
            </div>
          </div>
          <details className="text-xs">
            <summary className="cursor-pointer text-muted-foreground">
              Вторая роль (чтобы проверить «чужие» данные / права)
            </summary>
            <div className="grid sm:grid-cols-2 gap-2 mt-2">
              <Input placeholder="логин 2" value={user2} onChange={(e) => setUser2(e.target.value)} />
              <Input
                type="password"
                placeholder="пароль 2"
                value={pass2}
                onChange={(e) => setPass2(e.target.value)}
              />
            </div>
          </details>
          {error ? <Alert variant="error">{error}</Alert> : null}
          <Button onClick={startWizard} disabled={busy || url.length < 8}>
            {busy ? "Запуск…" : "Проверить сайт"}
          </Button>
        </div>
      </section>

      {scanId ? (
        <section className="rounded-xl border border-border p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="font-semibold">Результат</h2>
            <div className="flex gap-2 text-xs">
              <button type="button" className="underline" onClick={() => void refreshHealth(scanId)}>
                Обновить оценку
              </button>
              <Link href={`/scans/${scanId}`} className="text-primary underline">
                Открыть скан
              </Link>
            </div>
          </div>

          {score != null ? (
            <>
              <div
                className={cn(
                  "rounded-lg border p-4 flex flex-wrap gap-4 items-center",
                  health?.protected_enough
                    ? "border-emerald-200 bg-emerald-50"
                    : health?.risk_level === "high"
                      ? "border-red-200 bg-red-50"
                      : "border-amber-200 bg-amber-50"
                )}
              >
                <ScoreRing score={score} size={88} />
                <div className="min-w-0 flex-1 space-y-1">
                  <p className="text-xs uppercase tracking-wide text-muted-foreground">
                    Оценка защиты
                  </p>
                  <p className="text-sm">
                    Риск: <strong>{health?.risk_ru}</strong>
                    {health?.protected_enough ? " · условно защищён" : ""}
                  </p>
                  <p className="text-sm leading-relaxed">{health?.verdict_ru}</p>
                  <p className="text-[11px] text-muted-foreground">{health?.disclaimer_ru}</p>
                </div>
              </div>

              <div>
                <h3 className="text-sm font-medium mb-2">Сделайте сейчас</h3>
                <ol className="space-y-3">
                  {(health?.top_actions || []).map((a, i) => (
                    <li key={i} className="rounded-lg border border-border/60 p-3 text-sm bg-background/40">
                      <p className="font-medium">
                        {i + 1}. {a.title_ru}
                      </p>
                      <p className="text-xs text-muted-foreground mt-1">{a.why_ru}</p>
                      <ul className="mt-2 text-xs space-y-1 list-disc pl-4">
                        {(a.steps_ru || []).map((s, j) => (
                          <li key={j}>{s}</li>
                        ))}
                      </ul>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="flex flex-wrap gap-2">
                <a
                  className="text-xs px-3 py-1.5 rounded border border-border hover:bg-muted"
                  href={`${apiBase}/api/v1/smb/scans/${scanId}/report.md`}
                  target="_blank"
                  rel="noreferrer"
                >
                  Скачать отчёт (MD)
                </a>
                <Button type="button" className="text-xs h-8" onClick={() => void enableMonitor()}>
                  Еженедельный мониторинг
                </Button>
              </div>

              <details className="text-xs text-muted-foreground">
                <summary className="cursor-pointer font-medium text-foreground/80">
                  Экспорт для инженера / CI · SARIF, coverage, proof-pack
                </summary>
                <p className="mt-2 mb-2 leading-relaxed">
                  Обычному владельцу сайта достаточно PDF выше. Эти файлы — если DevOps или
                  пентестер просит артефакты. Расшифровка — в{" "}
                  <Link href="/help#glossary" className="text-teal-800 hover:underline">
                    словаре справки
                  </Link>
                  .
                </p>
                <div className="flex flex-wrap gap-2">
                  <a
                    className="px-3 py-1.5 rounded border border-border hover:bg-muted"
                    href={`${apiBase}/api/v1/product/scans/${scanId}/proof-pack`}
                    target="_blank"
                    rel="noreferrer"
                    title="Пачка доказательств — приложить к тикету"
                  >
                    Proof-pack · доказательства для тикета
                  </a>
                  <a
                    className="px-3 py-1.5 rounded border border-border hover:bg-muted"
                    href={`${apiBase}/api/v1/product/scans/${scanId}/coverage-map`}
                    target="_blank"
                    rel="noreferrer"
                    title="Что успели проверить на сайте"
                  >
                    Coverage map · что проверили
                  </a>
                  <a
                    className="px-3 py-1.5 rounded border border-border hover:bg-muted"
                    href={`${apiBase}/api/v1/product/scans/${scanId}/compliance`}
                    target="_blank"
                    rel="noreferrer"
                    title="Чеклист типовых веб-рисков и оплаты"
                  >
                    OWASP/PCI · чеклист гигиены
                  </a>
                  <a
                    className="px-3 py-1.5 rounded border border-border hover:bg-muted"
                    href={`${apiBase}/api/v1/product/scans/${scanId}/sarif`}
                    target="_blank"
                    rel="noreferrer"
                    title="Файл для GitHub/GitLab Code Scanning"
                  >
                    SARIF · для CI / GitHub
                  </a>
                </div>
              </details>

              {sealHtml ? (
                <div className="text-xs space-y-1">
                  <p className="font-medium text-emerald-700">Бейдж доступен</p>
                  <pre className="bg-muted p-2 rounded overflow-x-auto">{sealHtml}</pre>
                </div>
              ) : health?.seal?.note_ru ? (
                <p className="text-xs text-muted-foreground">{health.seal.note_ru}</p>
              ) : null}
            </>
          ) : (
            <p className="text-sm text-muted-foreground">
              Скан {scanId.slice(0, 8)}… — дождитесь завершения на странице скана, затем «Обновить
              оценку».
            </p>
          )}
        </section>
      ) : null}

      {monitors.length > 0 ? (
        <section className="text-xs text-muted-foreground space-y-1">
          <p className="font-medium text-foreground">Мониторы</p>
          {monitors.map((m) => (
            <div key={m.id} className="flex justify-between gap-2">
              <span>
                цель {m.target_id.slice(0, 8)}… · каждые {m.interval_hours}ч · след.{" "}
                {m.next_run_at ? new Date(m.next_run_at).toLocaleString() : "—"}
              </span>
              <button
                type="button"
                className="underline"
                onClick={async () => {
                  await api.deleteSmbMonitor(m.id);
                  setMonitors(await api.listSmbMonitors());
                }}
              >
                удалить
              </button>
            </div>
          ))}
        </section>
      ) : null}
    </div>
  );
}
