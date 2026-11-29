"use client";

import { useState } from "react";
import { Terminal, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, type ScanOptions } from "@/lib/api";

interface Props {
  scanId: string;
  scanOptions: ScanOptions | null;
  onScanEventLogged?: () => void;
}

const QUICK_TOOLS = [
  { id: "nmap", label: "Nmap" },
  { id: "nuclei", label: "Nuclei" },
  { id: "msf", label: "MSF aux" },
  { id: "crackmapexec", label: "CME SMB" },
] as const;

export function InfraToolsPanel({ scanId, scanOptions, onScanEventLogged }: Props) {
  const infra = scanOptions?.infra;
  const [cmd, setCmd] = useState("nmap -sV --open ");
  const [output, setOutput] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!infra?.sandbox_enabled) {
    return (
      <p className="text-xs text-amber-500/90">
        Модуль <strong>infra</strong> требует Docker, но на сервере{" "}
        <code className="text-[10px]">INFRA_SANDBOX_ENABLED=false</code>.
      </p>
    );
  }

  const runTool = async (tool: string) => {
    setLoading(true);
    setError(null);
    setOutput(null);
    try {
      const res = await api.infraTool(scanId, tool);
      const text =
        res.stdout || res.stderr || res.error || JSON.stringify(res, null, 2);
      setOutput(String(text).slice(0, 12000));
      onScanEventLogged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Tool failed");
    } finally {
      setLoading(false);
    }
  };

  const runExec = async () => {
    setLoading(true);
    setError(null);
    setOutput(null);
    try {
      const res = await api.infraExec(scanId, cmd);
      const text =
        res.stdout || res.stderr || res.error || JSON.stringify(res, null, 2);
      setOutput(String(text).slice(0, 12000));
      onScanEventLogged?.();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Exec failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-2 text-xs">
      <p className="flex items-center gap-1 font-medium text-foreground">
        <Terminal className="h-3 w-3" /> Kali sandbox
        {infra.sandbox_available ? (
          <span className="text-green-600 dark:text-green-400">online</span>
        ) : (
          <span className="text-amber-600 dark:text-amber-400">offline</span>
        )}
      </p>
      {!infra.sandbox_available && infra.hint && (
        <p className="text-muted-foreground font-mono">{infra.hint}</p>
      )}
      <div className="flex flex-wrap gap-1">
        {QUICK_TOOLS.map((t) => (
          <Button
            key={t.id}
            type="button"
            size="sm"
            variant="outline"
            disabled={loading || !infra.sandbox_available}
            onClick={() => runTool(t.id)}
          >
            {t.label}
          </Button>
        ))}
      </div>
      <div className="flex gap-1">
        <Input
          className="h-8 font-mono text-[11px]"
          value={cmd}
          onChange={(e) => setCmd(e.target.value)}
          placeholder="shell command in Kali…"
        />
        <Button
          type="button"
          size="sm"
          disabled={loading || !infra.sandbox_available || !cmd.trim()}
          onClick={runExec}
        >
          {loading ? <Loader2 className="h-3 w-3 animate-spin" /> : "Run"}
        </Button>
      </div>
      {error && <p className="text-destructive">{error}</p>}
      {output && (
        <pre className="max-h-48 overflow-auto rounded border bg-muted/30 p-2 font-mono text-[10px] whitespace-pre-wrap">
          {output}
        </pre>
      )}
      <p className="text-[10px] text-muted-foreground">
        Вывод сохраняется в журнал Live (фильтр Infra) и в PDF-отчёт.
      </p>
      {(infra.domains?.length ?? 0) > 0 && (
        <details className="text-muted-foreground">
          <summary>AD / cloud / mobile playbooks</summary>
          <ul className="mt-1 list-disc pl-4">
            {infra.domains.map((d) => (
              <li key={d.id}>
                <span className="font-medium text-foreground">{d.title}</span>
                {(d.commands?.length ?? 0) > 0 && (
                  <pre className="mt-0.5 text-[10px]">{(d.commands ?? []).slice(0, 3).join("\n")}</pre>
                )}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
