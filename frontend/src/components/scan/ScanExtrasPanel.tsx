"use client";

import { useEffect, useRef, useState } from "react";
import { ChevronDown, Upload, Users } from "lucide-react";
import { Button } from "@/components/ui/button";
import { api, type ScanOptions } from "@/lib/api";
import { InfraToolsPanel } from "@/components/scan/InfraToolsPanel";
import { cn } from "@/lib/utils";

interface Props {
  scanId: string;
  scanOptions: ScanOptions | null;
  onUpdated: () => void;
}

export function ScanExtrasPanel({ scanId, scanOptions, onUpdated }: Props) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [open, setOpen] = useState(false);
  const [harLoading, setHarLoading] = useState(false);
  const [harMsg, setHarMsg] = useState<string | null>(null);
  const [sessionCtx, setSessionCtx] = useState<{
    roles: unknown[];
    hierarchy_hint?: unknown;
  } | null>(null);
  const [sessionError, setSessionError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getSessionContext(scanId)
      .then(setSessionCtx)
      .catch((e) =>
        setSessionError(e instanceof Error ? e.message : "Session context unavailable")
      );
  }, [scanId]);

  const uploadHar = async (file: File) => {
    setHarLoading(true);
    setHarMsg(null);
    try {
      const res = await api.uploadHar(scanId, file);
      setHarMsg(`Imported ${res.imported_endpoints} endpoints from ${res.har_entries} HAR entries.`);
      onUpdated();
    } catch (e) {
      setHarMsg(e instanceof Error ? e.message : "HAR import failed");
    } finally {
      setHarLoading(false);
    }
  };

  const roleCount = sessionCtx?.roles?.length ?? 0;
  const sessionHint = sessionError
    ? "session: n/a"
    : roleCount > 0
      ? `session: ${roleCount} role(s)`
      : "session: none";

  return (
    <div className="mb-3 rounded-md border border-border/50 bg-muted/20 text-xs">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left hover:bg-muted/40"
      >
        <span className="text-muted-foreground">
          Дополнительно — <span className="font-mono">{sessionHint}</span>
          {harMsg ? ` · ${harMsg}` : null}
        </span>
        <ChevronDown className={cn("h-3.5 w-3.5 shrink-0 transition-transform", open && "rotate-180")} />
      </button>
      {open && (
        <div className="grid gap-3 border-t border-border/50 px-3 py-2 sm:grid-cols-2 lg:grid-cols-3">
          <div>
            <p className="mb-1 flex items-center gap-1 font-medium text-foreground">
              <Users className="h-3 w-3" /> Session context
            </p>
            <div className="max-h-28 overflow-y-auto font-mono text-[11px] text-muted-foreground">
              {sessionError ? (
                <p>{sessionError}</p>
              ) : sessionCtx?.roles?.length ? (
                <pre className="whitespace-pre-wrap">{JSON.stringify(sessionCtx, null, 2)}</pre>
              ) : (
                <p>Нет multi-role данных. Вторую роль — при старте скана (Authenticated).</p>
              )}
            </div>
          </div>
          <div>
            <p className="mb-1 flex items-center gap-1 font-medium text-foreground">
              <Upload className="h-3 w-3" /> HAR import
            </p>
            <input
              ref={fileRef}
              type="file"
              accept=".har,application/json"
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void uploadHar(f);
                e.target.value = "";
              }}
            />
            <Button
              variant="outline"
              size="sm"
              className="h-7 text-xs"
              disabled={harLoading}
              onClick={() => fileRef.current?.click()}
            >
              {harLoading ? "Importing…" : "Upload HAR"}
            </Button>
          </div>
          <div>
            <InfraToolsPanel
              scanId={scanId}
              scanOptions={scanOptions}
              onScanEventLogged={onUpdated}
            />
          </div>
        </div>
      )}
    </div>
  );
}
