"use client";

import type { ModuleResult, ResultRole } from "@/lib/scanActivity";
import { moduleLabel } from "@/lib/scanActivity";
import { RESULT_ROLE_LABELS } from "@/lib/scanResultRole";

function Stat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded-md border border-border/50 bg-background/40 px-3 py-2">
      <p className="text-[11px] uppercase tracking-wide text-muted-foreground">{label}</p>
      <p className="text-lg font-semibold tabular-nums">{value}</p>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string | number }) {
  return (
    <p className="text-sm">
      <span className="text-muted-foreground">{label}: </span>
      <span className="font-medium">{value}</span>
    </p>
  );
}

function UrlList({ urls, title }: { urls: string[]; title: string }) {
  if (!urls.length) return null;
  return (
    <div>
      <p className="text-xs font-semibold text-foreground/90 mb-1">{title}</p>
      <ul className="text-sm font-mono space-y-1 max-h-48 overflow-y-auto">
        {urls.map((u) => (
          <li key={u} className="break-all text-muted-foreground">
            {u}
          </li>
        ))}
      </ul>
    </div>
  );
}

function TitleList({ titles, title }: { titles: string[]; title: string }) {
  if (!titles.length) return null;
  return (
    <div>
      <p className="text-xs font-semibold text-foreground/90 mb-1">{title}</p>
      <ul className="text-sm list-disc list-inside space-y-0.5 text-muted-foreground">
        {titles.map((t) => (
          <li key={t}>{t}</li>
        ))}
      </ul>
    </div>
  );
}

function FindingsSummaryBlock({ result }: { result: ModuleResult }) {
  const bySev = result.by_severity as Record<string, number> | undefined;
  const byCat = result.by_category as Record<string, number> | undefined;
  const titles = (result.sample_titles as string[]) ?? [];

  return (
    <>
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
        <Stat label="Находок" value={Number(result.findings_count ?? 0)} />
        <Stat label="Подтверждено" value={Number(result.confirmed_count ?? 0)} />
        {bySev && Object.keys(bySev).length > 0 ? (
          <Stat label="Критичных+" value={(bySev.critical ?? 0) + (bySev.high ?? 0)} />
        ) : null}
      </div>
      {bySev && Object.keys(bySev).length > 0 ? (
        <p className="text-xs text-muted-foreground">
          По severity:{" "}
          {Object.entries(bySev)
            .map(([k, v]) => `${k}: ${v}`)
            .join(" · ")}
        </p>
      ) : null}
      {byCat && Object.keys(byCat).length > 0 ? (
        <p className="text-xs text-muted-foreground">
          По категориям:{" "}
          {Object.entries(byCat)
            .map(([k, v]) => `${k}: ${v}`)
            .join(" · ")}
        </p>
      ) : null}
      <TitleList titles={titles} title="Примеры находок" />
    </>
  );
}

function ProgressResultBody({ result }: { result: ModuleResult }) {
  const kind = String(result.kind ?? "");

  if (kind === "fuzz" || result.threat_type) {
    const anomalyTypes = result.anomaly_types as string[] | undefined;
    return (
      <div className="space-y-3">
        {result.threat_type ? (
          <Row label="Тип проверки" value={String(result.threat_type)} />
        ) : null}
        {result.parameter ? (
          <Row label="Параметр URL/формы" value={`\`${result.parameter}\``} />
        ) : null}
        {result.payload_index != null && result.payloads_total != null ? (
          <Row
            label="Прогресс payload"
            value={`${result.payload_index} / ${result.payloads_total}`}
          />
        ) : result.payloads_planned != null ? (
          <Row label="Payload в словаре" value={Number(result.payloads_planned)} />
        ) : null}
        {result.payload_description ? (
          <Row label="Шаблон" value={String(result.payload_description)} />
        ) : null}
        {result.current_payload ? (
          <div>
            <p className="text-xs font-semibold text-foreground/90 mb-1">
              Сейчас подставляется
            </p>
            <pre className="text-xs font-mono bg-muted/50 p-3 rounded whitespace-pre-wrap break-all max-h-40 overflow-y-auto">
              {String(result.current_payload)}
            </pre>
          </div>
        ) : null}
        {result.request_preview ? (
          <div>
            <p className="text-xs font-semibold text-foreground/90 mb-1">Запрос с payload</p>
            <pre className="text-xs font-mono bg-muted/50 p-3 rounded whitespace-pre-wrap break-all">
              {String(result.request_preview)}
            </pre>
          </div>
        ) : null}
        {result.anomaly ? (
          <p className="text-sm text-amber-400">
            Обнаружена аномалия
            {anomalyTypes?.length ? `: ${anomalyTypes.join(", ")}` : ""}
          </p>
        ) : null}
        {result.endpoint_index != null && result.endpoint_total != null ? (
          <Row
            label="Endpoint"
            value={`${result.endpoint_index} / ${result.endpoint_total}`}
          />
        ) : null}
        {result.endpoints_planned != null ? (
          <Row label="Endpoints в фазе" value={Number(result.endpoints_planned)} />
        ) : null}
        {(result.threat_types as string[])?.length ? (
          <Row label="Угрозы" value={(result.threat_types as string[]).join(", ")} />
        ) : null}
        {result.safe_mode !== undefined ? (
          <Row label="Safe mode" value={result.safe_mode ? "да" : "нет"} />
        ) : null}
      </div>
    );
  }

  return (
    <pre className="text-xs font-mono bg-muted/50 p-3 rounded overflow-x-auto max-h-32">
      {JSON.stringify(result, null, 2)}
    </pre>
  );
}

function ProbeResultBody({ result }: { result: ModuleResult }) {
  if (result.path) {
    return (
      <div className="space-y-1">
        <Row label="Путь" value={`/${result.path}`} />
        {result.status != null ? <Row label="HTTP" value={Number(result.status)} /> : null}
        {result.length != null ? <Row label="Размер ответа" value={`${result.length} B`} /> : null}
      </div>
    );
  }
  if (result.header) {
    return (
      <div className="space-y-1">
        <Row label="Заголовок" value={String(result.header)} />
        <Row label="Есть" value={result.present ? "да" : "нет"} />
        {result.value ? (
          <p className="text-xs font-mono text-muted-foreground break-all">{String(result.value)}</p>
        ) : null}
      </div>
    );
  }
  if ((result.missing_flags as string[])?.length) {
    return (
      <Row
        label="Нет флагов cookie"
        value={(result.missing_flags as string[]).join(", ")}
      />
    );
  }
  if (result.tool) {
    return (
      <div className="space-y-1">
        <Row label="Инструмент" value={String(result.tool)} />
        {result.exit_code !== undefined ? (
          <Row label="Exit code" value={Number(result.exit_code)} />
        ) : null}
      </div>
    );
  }
  return (
    <pre className="text-xs font-mono bg-muted/50 p-3 rounded overflow-x-auto max-h-32">
      {JSON.stringify(result, null, 2)}
    </pre>
  );
}

function SummaryBody({ result }: { result: ModuleResult }) {
  const kind = String(result.kind ?? "");

  if (kind === "recon") {
    return (
      <>
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
          <Stat label="Поддомены" value={Number(result.subdomains_count ?? 0)} />
          <Stat label="Доп. хосты" value={(result.discovered_hosts as string[])?.length ?? 0} />
          <Stat label="Находок" value={Number(result.findings_count ?? 0)} />
        </div>
        {(result.technology as string[])?.length ? (
          <ul className="text-sm list-disc list-inside text-muted-foreground">
            {(result.technology as string[]).map((t) => (
              <li key={t}>{t}</li>
            ))}
          </ul>
        ) : null}
        <UrlList title="Поддомены" urls={(result.subdomains as string[]) ?? []} />
        <UrlList title="Хосты" urls={(result.discovered_hosts as string[]) ?? []} />
      </>
    );
  }

  if (kind === "crawl") {
    const gqlProbed = Number(result.graphql_paths_probed ?? 0);
    const gqlConfirmed = Number(result.graphql_paths_confirmed ?? 0);
    return (
      <>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          <Stat label="Страниц" value={Number(result.pages_visited ?? 0)} />
          <Stat label="Endpoints" value={Number(result.endpoints_discovered ?? 0)} />
          <Stat label="Форм" value={Number(result.forms_found ?? 0)} />
          <Stat label="Параметров" value={Number(result.parameters_found ?? 0)} />
        </div>
        {gqlProbed > 0 ? (
          <p className="text-sm text-muted-foreground">
            GraphQL-пути (типовой список): прощупано {gqlProbed}, подтверждено {gqlConfirmed}.
            {gqlConfirmed === 0
              ? " На сайте GraphQL не обнаружен — в списке ниже только реальный обход."
              : ""}
          </p>
        ) : null}
        {typeof result.note_ru === "string" && result.note_ru ? (
          <p className="text-sm text-muted-foreground">{result.note_ru}</p>
        ) : null}
        <UrlList title="Примеры URL (обход + подтверждённый GraphQL)" urls={(result.sample_urls as string[]) ?? []} />
        {(result.graphql_confirmed_urls as string[])?.length ? (
          <UrlList title="Подтверждённый GraphQL" urls={result.graphql_confirmed_urls as string[]} />
        ) : null}
      </>
    );
  }

  if (kind === "waf_detect") {
    return (
      <>
        <Stat label="WAF/CDN" value={result.waf_detected ? "Да" : "Нет"} />
        <p className="text-sm text-muted-foreground">{String(result.note_ru ?? "")}</p>
        {(result.detections as string[])?.map((d) => (
          <p key={d} className="text-sm">
            {d}
          </p>
        ))}
      </>
    );
  }

  if (kind === "cache_audit") {
    const replay = result.replay_probe as Record<string, unknown> | undefined;
    const privateUrls = (result.cacheable_private_urls as string[]) ?? [];
    return (
      <div className="space-y-3">
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
          <Stat label="URL проверено" value={Number(result.urls_checked ?? 0)} />
          <Stat label="Приватных cacheable" value={Number(result.cacheable_private_count ?? 0)} />
          <Stat label="Признаков cache" value={(result.cache_signals as string[])?.length ?? 0} />
        </div>
        {typeof result.note_ru === "string" ? (
          <p className="text-sm text-muted-foreground">{result.note_ru}</p>
        ) : null}
        {replay ? (
          <div className="text-sm space-y-1">
            <Row label="Safe replay" value={replay.same_body ? "одинаковый ответ" : "ответ изменился"} />
            {replay.second_cache ? <Row label="Cache status" value={String(replay.second_cache)} /> : null}
            {replay.second_age ? <Row label="Age" value={String(replay.second_age)} /> : null}
          </div>
        ) : null}
        <UrlList title="Потенциально приватные cacheable URL" urls={privateUrls} />
      </div>
    );
  }

  if (kind === "dir_discovery") {
    return (
      <>
        <div className="grid grid-cols-2 gap-2">
          <Stat label="Путей" value={Number(result.paths_probed ?? 0)} />
          <Stat
            label="Чувствительных"
            value={(result.sensitive_paths as string[])?.length ?? 0}
          />
        </div>
        <UrlList title="Чувствительные URL" urls={(result.sensitive_paths as string[]) ?? []} />
      </>
    );
  }

  if (kind === "fuzz") {
    return (
      <>
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
          <Stat label="Endpoints" value={Number(result.endpoints_tested ?? 0)} />
          <Stat label="Аномалий" value={Number(result.anomalies_found ?? 0)} />
          <Stat label="Safe mode" value={result.safe_mode ? "да" : "нет"} />
        </div>
        {(result.threat_types as string[])?.length ? (
          <p className="text-xs text-muted-foreground">
            Угрозы: {(result.threat_types as string[]).join(", ")}
          </p>
        ) : null}
      </>
    );
  }

  if (kind === "credential_brute") {
    return (
      <>
        <Row label="Словарь" value={String(result.wordlist ?? "—")} />
        <Stat label="Находок" value={Number(result.findings_count ?? 0)} />
        <FindingsSummaryBlock result={result} />
      </>
    );
  }

  if (result.findings_count !== undefined) {
    return <FindingsSummaryBlock result={result} />;
  }

  return (
    <pre className="text-xs font-mono bg-muted/50 p-3 rounded overflow-x-auto max-h-48">
      {JSON.stringify(result, null, 2)}
    </pre>
  );
}

export function ModuleResultSection({
  result,
  role,
  fromSibling,
  moduleId,
}: {
  result: ModuleResult;
  role: ResultRole;
  fromSibling?: boolean;
  moduleId?: string;
}) {
  const meta = RESULT_ROLE_LABELS[role];
  const kind = String(result.kind ?? moduleId ?? "");

  return (
    <div className={`rounded-lg border p-4 space-y-3 ${meta.border}`}>
      <div>
        <p className={`text-sm font-semibold ${meta.titleClass}`}>
          {meta.title}
          {kind && role === "summary" ? ` · ${moduleLabel(kind)}` : null}
        </p>
        <p className="text-xs text-muted-foreground mt-1">{meta.hint}</p>
        {fromSibling && role === "summary" ? (
          <p className="text-xs text-muted-foreground mt-0.5">
            Подставлено из события «… завершён» этого модуля.
          </p>
        ) : null}
        {result.note_ru && role === "summary" ? (
          <p className="text-sm text-muted-foreground mt-1">{String(result.note_ru)}</p>
        ) : null}
      </div>

      {role === "progress" && <ProgressResultBody result={result} />}
      {role === "probe" && <ProbeResultBody result={result} />}
      {role === "finding" && (
        <div className="space-y-1 text-sm">
          <Row label="Категория" value={String(result.category ?? "—")} />
          <Row label="Severity" value={String(result.severity ?? "—")} />
          {result.confirmed !== undefined ? (
            <Row label="Подтверждено" value={result.confirmed ? "да" : "нет"} />
          ) : null}
        </div>
      )}
      {role === "summary" && <SummaryBody result={result} />}
    </div>
  );
}
