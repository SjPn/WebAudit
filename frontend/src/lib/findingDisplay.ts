import type { Finding } from "@/lib/api";
import type { FindingGuidance } from "@/components/findings/FindingGuidanceSection";
import type { FindingRemediation } from "@/components/findings/FindingRemediationSection";
import type { ManualConcreteStep } from "@/components/findings/FindingManualFollowupSection";

/** Strip scanner status prefixes from finding titles for display. */
export function cleanFindingTitle(title: string): string {
  let t = title.trim();
  for (let i = 0; i < 5; i++) {
    const next = t.replace(/^\[(?:Verified|Re-verified|Reverified|Downgraded|Unconfirmed)\]\s*/i, "");
    if (next === t) break;
    t = next.trim();
  }
  return t.replace(/\s{2,}/g, " ");
}

/** Collapsible UI groups for noisy finding categories. */
export const FINDING_DISPLAY_GROUPS: Record<string, { label: string; categories: string[] }> = {
  headers: {
    label: "Заголовки и hardening",
    categories: ["security-headers", "clickjacking"],
  },
  csrf: {
    label: "CSRF",
    categories: ["csrf"],
  },
  discovery: {
    label: "Пути и админка",
    categories: ["admin-panel", "path-discovery", "admin_panel"],
  },
};

export function findingDisplayGroup(category: string): string | null {
  const cat = category.toLowerCase();
  for (const [key, g] of Object.entries(FINDING_DISPLAY_GROUPS)) {
    if (g.categories.includes(cat)) return key;
  }
  return null;
}

export function stripDescriptionAppendix(description: string): string {
  const markers = ["\n\n— Чем грозит:", "\n— Чем грозит:", "\n\n—"];
  let cut = description;
  for (const m of markers) {
    const idx = cut.indexOf(m);
    if (idx > 0) cut = cut.slice(0, idx);
  }
  return cut.trim();
}

export function findingEssence(finding: Finding, guidance?: FindingGuidance | null): string {
  const raw = stripDescriptionAppendix(finding.description || "");
  if (raw && raw.length < 400) return raw;
  if (raw) return raw.slice(0, 280).trim() + "…";
  return guidance?.title_ru || finding.title;
}

export function collectVerifyCommands(
  finding: Finding,
  curlPoc: string | null,
  concreteSteps: ManualConcreteStep[] | undefined,
  extraCommands?: string[]
): string[] {
  const cmds: string[] = [];
  for (const c of extraCommands ?? []) {
    const t = c.trim();
    if (t) cmds.push(t);
  }
  if (curlPoc) cmds.push(curlPoc);
  for (const step of concreteSteps ?? []) {
    if (step.command?.trim()) cmds.push(step.command.trim());
  }
  for (const line of finding.reproduction_steps ?? []) {
    const t = line.trim();
    if (t && !cmds.some((c) => c.includes(t))) cmds.push(t);
  }
  return cmds.slice(0, 4);
}

export function collectFixSteps(
  remediation: FindingRemediation | null | undefined,
  guidance: FindingGuidance | null | undefined
): { text: string; commands?: string[] }[] {
  const out: { text: string; commands?: string[] }[] = [];
  for (const opt of remediation?.fix_options ?? []) {
    const cmds = (opt.commands ?? []).filter(Boolean);
    out.push({
      text: opt.title + (opt.description ? ` — ${opt.description}` : ""),
      commands: cmds.length ? cmds : undefined,
    });
  }
  if (out.length === 0) {
    for (const step of guidance?.remediation_steps ?? []) {
      if (step.trim()) out.push({ text: step.trim() });
    }
  }
  for (const step of remediation?.next_steps_for_client ?? []) {
    if (step.trim() && !out.some((x) => x.text === step)) {
      out.push({ text: step.trim() });
    }
  }
  return out.slice(0, 6);
}

export function primaryImpact(guidance?: FindingGuidance | null): string | null {
  if (!guidance) return null;
  const impact = guidance.impact_ru?.trim();
  if (impact) return impact;
  return guidance.consequences_ru?.trim() || null;
}
