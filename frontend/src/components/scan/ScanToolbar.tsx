"use client";

import { Pause, Play, Square, Sparkles, FileDown } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/Tooltip";
import { SCAN_TOOLBAR_HINTS } from "@/lib/uiHints";
import type { Scan } from "@/lib/api";

interface Props {
  scan: Scan | null;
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
  aiLoading,
  exportLoading,
  onPause,
  onResume,
  onStop,
  onAI,
  onExportPdf,
}: Props) {
  const status = scan?.status;

  return (
    <div className="flex flex-wrap gap-2">
      {status === "running" && (
        <Button variant="outline" size="sm" className="gap-1.5" onClick={onPause}>
          <Pause className="h-3.5 w-3.5" /> Pause
        </Button>
      )}
      {status === "paused" && (
        <Button variant="outline" size="sm" className="gap-1.5" onClick={onResume}>
          <Play className="h-3.5 w-3.5" /> Resume
        </Button>
      )}
      <Button variant="destructive" size="sm" className="gap-1.5" onClick={onStop}>
        <Square className="h-3.5 w-3.5" /> Stop
      </Button>
      <Tooltip content={SCAN_TOOLBAR_HINTS.ai} className="w-auto">
        <span className="inline-flex">
          <Button variant="outline" size="sm" className="gap-1.5" onClick={onAI} disabled={aiLoading}>
            <Sparkles className="h-3.5 w-3.5" />
            {aiLoading ? "AI running…" : "AI analysis"}
          </Button>
        </span>
      </Tooltip>
      <Tooltip content={SCAN_TOOLBAR_HINTS.pdf} className="w-auto">
        <span className="inline-flex">
          <Button variant="outline" size="sm" className="gap-1.5" onClick={onExportPdf} disabled={exportLoading}>
            <FileDown className="h-3.5 w-3.5" /> PDF отчёт
          </Button>
        </span>
      </Tooltip>
    </div>
  );
}

