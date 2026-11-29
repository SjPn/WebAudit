"use client";

const EXCERPT_KEYS = new Set([
  "excerpt",
  "preview",
  "response_body",
  "response_preview",
]);

export function extractExposedContent(evidence: Record<string, unknown> | undefined) {
  if (!evidence) return null;

  const excerpt =
    (typeof evidence.excerpt === "string" && evidence.excerpt) ||
    (typeof evidence.preview === "string" && evidence.preview) ||
    (typeof evidence.response_body === "string" && evidence.response_body) ||
    (typeof evidence.response_preview === "string" && evidence.response_preview) ||
    "";

  const contentSecrets = Array.isArray(evidence.content_secrets)
    ? (evidence.content_secrets as { type?: string; match?: string }[])
    : [];

  const hasBody = Boolean(excerpt.trim()) || contentSecrets.length > 0;
  if (!hasBody && evidence.status == null && !evidence.url) return null;

  return {
    url: typeof evidence.url === "string" ? evidence.url : undefined,
    path: typeof evidence.path === "string" ? evidence.path : undefined,
    status: evidence.status,
    contentLength: evidence.content_length,
    truncated: Boolean(evidence.truncated),
    encoding:
      typeof evidence.content_encoding === "string" ? evidence.content_encoding : "text",
    note: typeof evidence.excerpt_note === "string" ? evidence.excerpt_note : undefined,
    excerpt: excerpt.trim(),
    contentSecrets,
  };
}

export function stripExposedFromEvidence(evidence: Record<string, unknown>) {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(evidence)) {
    if (k === "guidance" || k === "content_secrets") continue;
    if (EXCERPT_KEYS.has(k)) continue;
    if (
      k === "content_length" ||
      k === "truncated" ||
      k === "line_count" ||
      k === "content_encoding" ||
      k === "excerpt_note"
    ) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

export function FindingExposedContent({
  evidence,
}: {
  evidence: Record<string, unknown> | undefined;
}) {
  const data = extractExposedContent(evidence);
  if (!data) return null;

  return (
    <section className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 p-4 space-y-3">
      <div>
        <p className="text-sm font-semibold text-cyan-300">Содержимое ответа сервера</p>
        <p className="text-xs text-muted-foreground mt-0.5">
          То, что вернул сайт по URL находки (не описание уязвимости).
        </p>
      </div>

      <div className="text-xs text-muted-foreground space-y-0.5">
        {data.url ? (
          <p>
            <span className="text-foreground/80">URL: </span>
            <span className="font-mono break-all">{data.url}</span>
          </p>
        ) : null}
        {data.path ? (
          <p>
            <span className="text-foreground/80">Путь: </span>
            <span className="font-mono">/{data.path}</span>
          </p>
        ) : null}
        {data.status != null ? <p>HTTP {String(data.status)}</p> : null}
        {data.contentLength != null ? (
          <p>Размер тела: {String(data.contentLength)} байт</p>
        ) : null}
        {data.truncated ? (
          <p className="text-amber-400/90">Показана только часть файла (лимит в отчёте).</p>
        ) : null}
        {data.note ? <p>{data.note}</p> : null}
      </div>

      {data.contentSecrets.length > 0 ? (
        <div>
          <p className="text-xs font-semibold mb-1">Паттерны секретов в теле</p>
          <ul className="text-xs list-disc ml-4 space-y-0.5">
            {data.contentSecrets.slice(0, 8).map((s, i) => (
              <li key={i}>
                <span className="font-medium">{s.type ?? "secret"}</span>
                {s.match ? `: ${String(s.match).slice(0, 80)}` : ""}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {data.excerpt ? (
        <pre className="text-xs font-mono bg-muted/60 p-3 rounded whitespace-pre-wrap break-all max-h-[min(50vh,24rem)] overflow-y-auto">
          {data.encoding === "binary" ? data.excerpt : data.excerpt}
        </pre>
      ) : (
        <p className="text-sm text-muted-foreground">Тело ответа пустое.</p>
      )}
    </section>
  );
}
