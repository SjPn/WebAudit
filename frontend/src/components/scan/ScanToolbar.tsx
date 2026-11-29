"use client";

import { Pause, Play, Square, Sparkles, FileDown } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/Tooltip";
import { SCAN_TOOLBAR_HINTS } from "@/lib/uiHints";
import type { Scan } from "@/lib/api";
import { useUiMode } from "@/lib/uiMode";

interface Props {
  scan: Scan | null;
  aiReachable?: boolean;
  aiHint?: string | null;
  aiLoading: boolean;
  exportLoading: boolean;
  onPause: () => void;
  onResume: () => void;
  onStop: () => void;
  onAI: () => void;
  onExportPdf: () => void;
}

export function ScanToolbar({
  scan,
  aiReachable = true,
  aiHint,
  aiLoading,
  exportLoading,
  onPause,
  onResume,
  onStop,
  onAI,
  onExportPdf,
}: Props) {
  const status = scan?.status;
  const { isSpecialist } = useUiMode();

  return (
    <div className="flex flex-wrap gap-2">
      {status === "running" && (
        <Tooltip content={SCAN_TOOLBAR_HINTS.pause} className="w-auto">
          <span className="inline-flex">
            <Button variant="outline" size="sm" className="gap-1.5" onClick={onPause}>
              <Pause className="h-3.5 w-3.5" /> Пауза
            </Button>
          </span>
        </Tooltip>
      )}
      {status === "paused" && (
        <Tooltip content={SCAN_TOOLBAR_HINTS.resume} className="w-auto">
          <span className="inline-flex">
            <Button variant="outline" size="sm" className="gap-1.5" onClick={onResume}>
              <Play className="h-3.5 w-3.5" /> Продолжить
            </Button>
          </span>
        </Tooltip>
      )}
      <Tooltip content={SCAN_TOOLBAR_HINTS.stop} className="w-auto">
        <span className="inline-flex">
          <Button variant="destructive" size="sm" className="gap-1.5" onClick={onStop}>
            <Square className="h-3.5 w-3.5" /> Стоп
          </Button>
        </span>
      </Tooltip>
      {isSpecialist ? (
        <Tooltip
          content={
            aiReachable === false
              ? `Нужен Ollama: ${aiHint ?? "проверьте GET /api/v1/ai/health"}`
              : SCAN_TOOLBAR_HINTS.ai
          }
          className="w-auto"
        >
          <span className="inline-flex">
            <Button
              variant="outline"
              size="sm"
              className="gap-1.5"
              onClick={onAI}
              disabled={aiLoading}
              title={aiReachable === false ? "Ollama недоступен" : undefined}
            >
              <Sparkles className="h-3.5 w-3.5" />
              {aiLoading ? "AI…" : "AI-анализ"}
            </Button>
          </span>
        </Tooltip>
      ) : null}
      <Tooltip content={SCAN_TOOLBAR_HINTS.pdf} className="w-auto">
        <span className="inline-flex">
          <Button
            variant="outline"
            size="sm"
            className="gap-1.5"
            onClick={onExportPdf}
            disabled={exportLoading}
          >
            <FileDown className="h-3.5 w-3.5" /> PDF-отчёт
          </Button>
        </span>
      </Tooltip>
    </div>
  );
}
