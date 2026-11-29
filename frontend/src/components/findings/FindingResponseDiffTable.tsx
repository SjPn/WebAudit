"use client";

export interface ResponseDiff {
  baseline?: Record<string, unknown>;
  payload_response?: Record<string, unknown>;
  delta?: Record<string, unknown>;
}

export function FindingResponseDiffTable({ diff }: { diff: ResponseDiff }) {
  const b = diff.baseline || {};
  const p = diff.payload_response || {};
  const d = diff.delta || {};
  if (!Object.keys(b).length && !Object.keys(p).length) return null;

  return (
    <div className="rounded border border-cyan-500/30 bg-cyan-500/5 p-2 text-xs space-y-2">
      <p className="font-semibold text-cyan-100/90">Diff: baseline → payload</p>
      <table className="w-full text-left border-collapse">
        <thead>
          <tr className="text-muted-foreground">
            <th className="pr-2 pb-1" />
            <th className="pr-2 pb-1">Baseline</th>
            <th className="pb-1">Payload</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td className="text-muted-foreground pr-2">HTTP</td>
            <td>{String(b.status ?? "—")}</td>
            <td>{String(p.status ?? "—")}</td>
          </tr>
          <tr>
            <td className="text-muted-foreground pr-2">Время (ms)</td>
            <td>{String(b.timing_ms ?? "—")}</td>
            <td>{String(p.timing_ms ?? "—")}</td>
          </tr>
          <tr>
            <td className="text-muted-foreground pr-2">Размер (b)</td>
            <td>{String(b.content_length ?? "—")}</td>
            <td>{String(p.content_length ?? "—")}</td>
          </tr>
        </tbody>
      </table>
      {(d.timing_ms != null || d.content_length != null) && (
        <p className="text-muted-foreground">
          Δ timing: {String(d.timing_ms ?? "—")} ms, Δ size: {String(d.content_length ?? "—")} b
          {d.status_changed ? ", код изменился" : ""}
        </p>
      )}
      {Boolean(b.preview || p.preview) && (
        <div className="grid gap-2 md:grid-cols-2">
          {b.preview ? (
            <div>
              <p className="text-muted-foreground mb-0.5">Baseline (фрагмент)</p>
              <pre className="bg-muted/50 p-1 rounded text-[10px] overflow-x-auto max-h-24">
                {String(b.preview)}
              </pre>
            </div>
          ) : null}
          {p.preview ? (
            <div>
              <p className="text-muted-foreground mb-0.5">Payload (фрагмент)</p>
              <pre className="bg-muted/50 p-1 rounded text-[10px] overflow-x-auto max-h-24">
                {String(p.preview)}
              </pre>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}
