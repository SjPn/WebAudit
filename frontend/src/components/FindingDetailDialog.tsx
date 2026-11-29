"use client";

import { useEffect, useMemo, useState } from "react";
import { api, type Finding } from "@/lib/api";
import { getVulnReferences, primaryReferenceLinks } from "@/lib/vulnReferences";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { type FindingGuidance } from "@/components/findings/FindingGuidanceSection";
import { type ManualConcreteStep } from "@/components/findings/FindingManualFollowupSection";
import type { ResponseDiff } from "@/components/findings/FindingResponseDiffTable";
import { FindingTriageBar } from "@/components/findings/FindingTriageBar";
import { TriageBadge } from "@/components/findings/TriageBadge";
import { FindingSocSection } from "@/components/findings/FindingSocSection";
import { FindingExportMenu } from "@/components/findings/FindingExportMenu";
import { type FindingRemediation } from "@/components/findings/FindingRemediationSection";
import {
  FindingDuplicateGroupBanner,
  type FindingDuplicateGroup,
} from "@/components/findings/FindingDuplicateGroupBanner";
import { FindingConfidenceBadge } from "@/components/findings/FindingConfidenceBadge";
import { FindingActionPlan } from "@/components/findings/FindingActionPlan";
import { cleanFindingTitle } from "@/lib/findingDisplay";
import { FindingDetailsCollapsible } from "@/components/findings/FindingDetailsCollapsible";
import { CollapsibleSection } from "@/components/ui/CollapsibleSection";
import { useUiMode } from "@/lib/uiMode";
import { Button } from "@/components/ui/button";
import {
  categoryLabelRu,
  categoryMeaningRu,
  categoryTestRu,
  severityHintRu,
  severityLabelRu,
} from "@/lib/vulnExplain";

function OwnerRemediationHint({ findingId }: { findingId: string }) {
  const [tip, setTip] = useState<{ title_ru: string; why_ru: string; steps_ru: string[] } | null>(
    null
  );
  useEffect(() => {
    api.getOwnerRemediation(findingId).then(setTip).catch(() => setTip(null));
  }, [findingId]);
  if (!tip) return null;
  return (
    <div className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm space-y-1">
      <p className="text-xs uppercase tracking-wide text-emerald-800/80">Что сделать</p>
      <p className="font-medium">{tip.title_ru}</p>
      <p className="text-xs text-muted-foreground">{tip.why_ru}</p>
      <ul className="text-xs list-disc pl-4 space-y-0.5">
        {tip.steps_ru.slice(0, 4).map((s, i) => (
          <li key={i}>{s}</li>
        ))}
      </ul>
    </div>
  );
}

const SEV_STYLES: Record<string, string> = {
  critical: "sev-critical",
  high: "sev-high",
  medium: "sev-medium",
  low: "sev-low",
  info: "sev-info",
};

interface Props {
  finding: Finding | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onFindingUpdated?: (f: Finding) => void;
}

export function FindingDetailDialog({ finding, open, onOpenChange, onFindingUpdated }: Props) {
  const { isOwner, isSpecialist } = useUiMode();
  const [showSoc, setShowSoc] = useState(false);
  const [retestBusy, setRetestBusy] = useState(false);
  const [duplicateGroup, setDuplicateGroup] = useState<FindingDuplicateGroup | null>(null);
  const [localFinding, setLocalFinding] = useState<Finding | null>(finding);
  const activeFinding = localFinding ?? finding;
  const refs = useMemo(
    () => (activeFinding ? getVulnReferences(activeFinding) : null),
    [activeFinding]
  );
  const docLinks = useMemo(
    () => (activeFinding ? primaryReferenceLinks(activeFinding) : []),
    [activeFinding]
  );
  const [remediation, setRemediation] = useState<FindingRemediation | null>(null);
  const [followup, setFollowup] = useState<{
    sections: { title: string; items: string[] }[];
    summary: string;
    context_note?: string | null;
    confidence?: { level: string; reason: string } | null;
    response_diff?: Record<string, unknown> | null;
    http_link?: { scan_id: string; transaction_id: string; label: string } | null;
    poc_markdown?: string | null;
    burp_request?: string | null;
    concrete_steps?: ManualConcreteStep[];
    methodology_summary?: string | null;
    infra_hints?: { id: string; title: string; commands: string[] }[];
    guidance?: FindingGuidance;
    remediation?: FindingRemediation;
  } | null>(null);

  const guidance = useMemo((): FindingGuidance | null => {
    const fromEvidence = activeFinding?.evidence?.guidance;
    if (fromEvidence && typeof fromEvidence === "object") {
      return fromEvidence as FindingGuidance;
    }
    return followup?.guidance ?? null;
  }, [activeFinding, followup]);

  useEffect(() => {
    setLocalFinding(finding);
    setShowSoc(false);
  }, [finding, open]);

  useEffect(() => {
    if (!activeFinding || !open) {
      if (!open) setDuplicateGroup(null);
      return;
    }
    let cancelled = false;
    api
      .getFindingDuplicateGroup(activeFinding.id)
      .then((data) => {
        if (!cancelled) setDuplicateGroup(data);
      })
      .catch(() => {
        if (!cancelled) setDuplicateGroup(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeFinding, open]);

  useEffect(() => {
    if (!activeFinding || !open) {
      if (!open) setRemediation(null);
      return;
    }
    let cancelled = false;
    api
      .getFindingRemediation(activeFinding.id)
      .then((data) => {
        if (!cancelled) setRemediation(data);
      })
      .catch(() => {
        if (!cancelled) setRemediation(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeFinding, open]);

  useEffect(() => {
    if (!activeFinding || !open || isOwner) {
      if (!open) setFollowup(null);
      return;
    }
    let cancelled = false;
    api
      .getFindingManualFollowup(activeFinding.id, "pentest")
      .then((data) => {
        if (!cancelled)
          setFollowup({
            sections: data.sections,
            summary: data.summary,
            context_note: data.context_note,
            confidence: data.confidence,
            response_diff: data.response_diff,
            http_link: data.http_link,
            poc_markdown: data.poc_markdown,
            burp_request: data.burp_request,
            concrete_steps: data.concrete_steps,
            methodology_summary: data.methodology_summary,
            infra_hints: data.infra_hints,
            guidance: data.guidance as FindingGuidance | undefined,
            remediation: data.remediation as FindingRemediation | undefined,
          });
      })
      .catch(() => {
        if (!cancelled) setFollowup(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeFinding, open, isOwner]);

  function handleFindingUpdated(f: Finding) {
    setLocalFinding(f);
    onFindingUpdated?.(f);
  }

  async function handleRetestFinding() {
    if (!activeFinding || retestBusy) return;
    setRetestBusy(true);
    try {
      const scan = await api.retestFinding(activeFinding.id);
      window.location.href = `/scans/${scan.id}`;
    } catch {
      setRetestBusy(false);
    }
  }

  const activeRemediation = remediation ?? followup?.remediation;
  const extraVerify = useMemo(() => {
    const cmds: string[] = [];
    if (followup?.burp_request?.trim()) cmds.push(followup.burp_request.trim());
    return cmds.length ? cmds : undefined;
  }, [followup?.burp_request]);

  const proofText =
    (typeof activeFinding?.evidence?.proof_of_exploit === "string"
      ? activeFinding.evidence.proof_of_exploit
      : null) ||
    (typeof activeFinding?.evidence?.proof_excerpt === "string"
      ? activeFinding.evidence.proof_excerpt
      : null) ||
    (typeof activeFinding?.evidence?.proof === "string" ? activeFinding.evidence.proof : null);

  const attempts = Array.isArray(activeFinding?.evidence?.attempts)
    ? activeFinding.evidence.attempts
    : undefined;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-3xl max-h-[92vh] overflow-y-auto">
        {activeFinding && refs ? (
          <>
            <DialogHeader>
              <DialogTitle className="text-left pr-8">
                {cleanFindingTitle(activeFinding.title)}
              </DialogTitle>
            </DialogHeader>
            <section className="space-y-4 text-sm">
              <div className="flex flex-wrap gap-2 items-center">
                <span
                  className={cn(
                    "px-2 py-0.5 rounded border text-xs",
                    SEV_STYLES[activeFinding.severity]
                  )}
                  title={severityHintRu(activeFinding.severity) ?? undefined}
                >
                  {severityLabelRu(activeFinding.severity)}
                </span>
                <span className="text-muted-foreground text-xs sm:text-sm">
                  {categoryLabelRu(activeFinding.category)}
                </span>
                {isSpecialist ? (
                  <TriageBadge status={activeFinding.triage_status || "open"} />
                ) : null}
              </div>

              {(categoryMeaningRu(activeFinding.category) ||
                severityHintRu(activeFinding.severity)) && (
                <div className="rounded-lg border border-teal-200 bg-teal-50/80 p-3 space-y-1.5">
                  <p className="text-xs uppercase tracking-wide text-teal-800/80">Что это значит</p>
                  {categoryMeaningRu(activeFinding.category) ? (
                    <p className="text-sm leading-relaxed">
                      {categoryMeaningRu(activeFinding.category)}
                    </p>
                  ) : null}
                  {severityHintRu(activeFinding.severity) ? (
                    <p className="text-xs text-muted-foreground">
                      Критичность: {severityHintRu(activeFinding.severity)}
                    </p>
                  ) : null}
                  {categoryTestRu(activeFinding.category) ? (
                    <p className="text-xs text-muted-foreground border-t border-border/40 pt-1.5">
                      Как проверяли: {categoryTestRu(activeFinding.category)}
                    </p>
                  ) : null}
                </div>
              )}

              <p className="text-sm leading-relaxed text-muted-foreground">
                {activeFinding.description}
              </p>

              {proofText ? (
                <div className="rounded-lg border border-border bg-muted/20 p-3 space-y-1">
                  <p className="text-xs uppercase tracking-wide text-muted-foreground">
                    Доказательство
                  </p>
                  <p className="font-mono text-xs break-all">{proofText}</p>
                </div>
              ) : null}

              <OwnerRemediationHint findingId={activeFinding.id} />

              {isOwner ? (
                <CollapsibleSection title="Технические детали" description="Для разработчика" badge="optional">
                  <FindingDetailsCollapsible
                    evidence={(activeFinding.evidence as Record<string, unknown>) ?? null}
                    docLinks={docLinks}
                    responseDiff={null}
                    concreteSteps={undefined}
                    methodologySections={undefined}
                    methodologySummary={null}
                    aiAnalysis={activeFinding.ai_analysis}
                    infraHints={undefined}
                    proof={proofText}
                    attempts={attempts}
                  />
                </CollapsibleSection>
              ) : (
                <>
                  {isSpecialist ? (
                    <>
                      <FindingTriageBar finding={activeFinding} onUpdated={handleFindingUpdated} />
                      <FindingExportMenu
                        findingId={activeFinding.id}
                        scanId={activeFinding.scan_id}
                      />
                    </>
                  ) : null}

                  {duplicateGroup ? <FindingDuplicateGroupBanner group={duplicateGroup} /> : null}
                  {followup?.confidence ? (
                    <FindingConfidenceBadge confidence={followup.confidence} />
                  ) : null}

                  <FindingActionPlan
                    finding={activeFinding}
                    guidance={guidance}
                    remediation={activeRemediation}
                    curlPoc={refs.curlPoc}
                    concreteSteps={followup?.concrete_steps}
                    extraVerifyCommands={extraVerify}
                    onRetest={handleRetestFinding}
                    retestBusy={retestBusy}
                  />

                  <FindingDetailsCollapsible
                    evidence={(activeFinding.evidence as Record<string, unknown>) ?? null}
                    docLinks={docLinks}
                    responseDiff={followup?.response_diff as ResponseDiff | null}
                    concreteSteps={followup?.concrete_steps}
                    methodologySections={followup?.sections}
                    methodologySummary={followup?.methodology_summary}
                    aiAnalysis={activeFinding.ai_analysis}
                    infraHints={followup?.infra_hints}
                    proof={proofText}
                    attempts={attempts}
                  />

                  <div className="pt-2 border-t border-border/60">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      className="text-xs"
                      onClick={() => setShowSoc((v) => !v)}
                    >
                      {showSoc ? "Скрыть SOC" : "Показать SOC-блок"}
                    </Button>
                    {showSoc ? <FindingSocSection findingId={activeFinding.id} /> : null}
                  </div>
                </>
              )}
            </section>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}
