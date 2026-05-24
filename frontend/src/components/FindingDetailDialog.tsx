"use client";

import { useEffect, useMemo, useState } from "react";
import { api, type Finding } from "@/lib/api";
import { getVulnReferences, type VulnLink } from "@/lib/vulnReferences";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { ExternalLink } from "lucide-react";

const SEV_STYLES: Record<string, string> = {
  critical: "bg-red-500/20 text-red-400 border-red-500/50",
  high: "bg-orange-500/20 text-orange-400 border-orange-500/50",
  medium: "bg-yellow-500/20 text-yellow-400 border-yellow-500/50",
  low: "bg-green-500/20 text-green-400 border-green-500/50",
  info: "bg-slate-500/20 text-slate-400 border-slate-500/50",
};

interface Props {
  finding: Finding | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

function LinkList({ title, links }: { title: string; links: VulnLink[] }) {
  if (links.length === 0) return null;
  return (
    <section>
      <p className="font-medium mb-2">{title}</p>
      <ul className="space-y-1.5">
        {links.map((link) => (
          <li key={link.href}>
            <a
              href={link.href}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 text-primary hover:underline text-xs break-all"
            >
              <ExternalLink className="h-3 w-3 shrink-0" />
              {link.label}
            </a>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function FindingDetailDialog({ finding, open, onOpenChange }: Props) {
  const refs = useMemo(
    () => (finding ? getVulnReferences(finding) : null),
    [finding]
  );
  const [followup, setFollowup] = useState<{
    sections: { title: string; items: string[] }[];
    summary: string;
  } | null>(null);

  useEffect(() => {
    if (!finding || !open) {
      setFollowup(null);
      return;
    }
    let cancelled = false;
    api
      .getFindingManualFollowup(finding.id)
      .then((data) => {
        if (!cancelled) setFollowup({ sections: data.sections, summary: data.summary });
      })
      .catch(() => {
        if (!cancelled) setFollowup(null);
      });
    return () => {
      cancelled = true;
    };
  }, [finding, open]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        {finding && refs ? (
          <>
            <DialogHeader>
              <DialogTitle className="text-left pr-8">{finding.title}</DialogTitle>
            </DialogHeader>
            <section className="space-y-4 text-sm">
              <div className="flex flex-wrap gap-2 items-center">
                <span
                  className={cn(
                    "px-2 py-0.5 rounded border text-xs uppercase",
                    SEV_STYLES[finding.severity]
                  )}
                >
                  {finding.severity}
                </span>
                <span className="text-muted-foreground">{finding.category}</span>
                {finding.evidence?.mitre_attack ? (
                  <span className="text-xs px-2 py-0.5 rounded border border-border text-muted-foreground">
                    MITRE {String(finding.evidence.mitre_attack)}
                  </span>
                ) : null}
                {finding.evidence?.owasp_wstg ? (
                  <span className="text-xs px-2 py-0.5 rounded border border-border text-muted-foreground">
                    {String(finding.evidence.owasp_wstg)}
                  </span>
                ) : null}
                {finding.cvss_score != null ? (
                  <span className="text-muted-foreground">
                    CVSS {finding.cvss_score.toFixed(1)}
                  </span>
                ) : null}
              </div>

              <p>{finding.description}</p>

              {typeof finding.evidence?.proof === "string" && finding.evidence.proof ? (
                <section className="rounded-lg border border-green-500/40 bg-green-500/10 p-3">
                  <p className="font-medium text-green-300 mb-1">Доказательство (реальная попытка)</p>
                  <p className="text-sm">{String(finding.evidence.proof)}</p>
                </section>
              ) : null}

              {Array.isArray(finding.evidence?.attempts) &&
              finding.evidence.attempts.length > 0 ? (
                <section>
                  <p className="font-medium mb-1">Журнал попыток</p>
                  <pre className="bg-muted p-3 rounded text-xs overflow-x-auto max-h-32">
                    {JSON.stringify(finding.evidence.attempts, null, 2)}
                  </pre>
                </section>
              ) : null}

              <LinkList title="Описание уязвимости" links={refs.docs} />
              <LinkList title="Готовые POC / cheat sheets" links={refs.poc} />
              <LinkList title="Эксплойты и PoC на GitHub" links={refs.exploits} />

              {refs.curlPoc ? (
                <section>
                  <p className="font-medium mb-1">POC (curl)</p>
                  <pre className="bg-muted p-3 rounded text-xs overflow-x-auto font-mono">
                    {refs.curlPoc}
                  </pre>
                </section>
              ) : null}

              {finding.reproduction_steps.length > 0 ? (
                <section>
                  <p className="font-medium mb-1">Reproduction steps</p>
                  <ol className="list-decimal ml-4 space-y-1">
                    {finding.reproduction_steps.map((s, i) => (
                      <li key={i} className="font-mono text-xs break-all">
                        {s}
                      </li>
                    ))}
                  </ol>
                </section>
              ) : null}

              {finding.evidence && Object.keys(finding.evidence).length > 0 ? (
                <section>
                  <p className="font-medium mb-1">Evidence</p>
                  <pre className="bg-muted p-3 rounded text-xs overflow-x-auto max-h-40">
                    {JSON.stringify(finding.evidence, null, 2)}
                  </pre>
                </section>
              ) : null}

              {finding.ai_analysis ? (
                <section>
                  <p className="font-medium mb-1">AI analysis</p>
                  <pre className="bg-muted p-3 rounded text-xs whitespace-pre-wrap max-h-40 overflow-y-auto">
                    {finding.ai_analysis}
                  </pre>
                </section>
              ) : null}

              {followup && followup.sections.length > 0 ? (
                <section className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-3">
                  <p className="font-medium text-amber-200 mb-1">Ручная проверка (checklist)</p>
                  <p className="text-xs text-muted-foreground mb-2">{followup.summary}</p>
                  {followup.sections.map((sec) => (
                    <div key={sec.title} className="mb-2">
                      <p className="text-xs font-semibold text-foreground/80">{sec.title}</p>
                      <ul className="list-disc ml-4 text-xs space-y-0.5">
                        {sec.items.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </section>
              ) : null}
            </section>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
