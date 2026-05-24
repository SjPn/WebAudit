"""Phase A: autonomous engagement — DAST scan → poll → rules → sandbox → FINAL REPORT."""

from __future__ import annotations

import json
import time
from typing import Any

from webaudit_red.agent.followup_rules import FollowUpAction, plan_followups
from webaudit_red import engagements
from webaudit_red.agent.loop import EngagementState
from webaudit_red.audit import audit_log
from webaudit_red.config import get_settings
from webaudit_red.llm import chat_simple
from webaudit_red.tools.recon_wrappers import ffuf_dirs, nmap_scan, nuclei_scan
from webaudit_red.tools.sandbox import sandbox_exec
from webaudit_red.webaudit_client import WebauditClient, ScanPreset


class AutonomousEngagementLoop:
    """Deterministic orchestration with optional LLM report polish."""

    def __init__(self, engagement: EngagementState) -> None:
        self.engagement = engagement
        self.settings = get_settings()
        self.api = WebauditClient()

    def _log(self, msg: str) -> None:
        self.engagement.transcript.append(msg)
        self.engagement.turns += 1
        engagements.save(self.engagement)

    async def run(self, objective: str, preset: ScanPreset = "red") -> EngagementState:
        self.engagement.mode = "autonomous"
        audit_log(
            self.engagement.id,
            "autonomous_start",
            {"target": self.engagement.target, "preset": preset},
        )

        target = self.engagement.target
        self._log(f"[autonomous] Objective: {objective}")
        self._log(f"[autonomous] Starting WEBAUDIT '{preset}' scan on {target}")

        started = await self.api.start_scan(
            target,
            preset=preset,
            scan_instruction=objective[:4000] if objective else None,
        )
        if started.get("error"):
            self.engagement.status = "error"
            self.engagement.error = started.get("error")
            self._log(f"[error] WEBAUDIT start failed: {started}")
            return self.engagement

        scan_id = started.get("id")
        self.engagement.scan_id = scan_id
        self._log(f"[autonomous] Scan id={scan_id} — polling findings & events")

        last_tick: dict[str, Any] = {"phase": None, "pct": -1, "t": 0.0}

        def on_tick(scan: dict) -> None:
            phase = scan.get("current_phase") or "—"
            pct = int(scan.get("progress_percent") or 0)
            now = time.monotonic()
            same_phase = phase == last_tick["phase"]
            small_pct = abs(pct - last_tick["pct"]) < 3
            recent = (now - float(last_tick["t"])) < 25.0
            if same_phase and small_pct and recent:
                return
            last_tick["phase"] = phase
            last_tick["pct"] = pct
            last_tick["t"] = now
            self._log(f"[scan] status={scan.get('status')} phase={phase} progress={pct}%")

        final_scan = await self.api.wait_for_scan(scan_id, on_tick=on_tick)
        status = final_scan.get("status", "unknown")
        if status == "timeout":
            self._log("[warn] Scan poll timeout — analyzing partial results")
        elif final_scan.get("error_message"):
            self._log(f"[warn] Scan error: {final_scan.get('error_message')}")

        findings = await self.api.get_findings(scan_id)
        events = await self.api.get_events(scan_id)
        self._log(f"[autonomous] Scan finished ({status}): {len(findings)} findings, {len(events)} events")

        followups = plan_followups(findings, events, target)
        self._log(f"[autonomous] Planned {len(followups)} follow-up action(s)")

        sandbox_ok = await self._sandbox_available()
        if not sandbox_ok:
            self._log("[autonomous] Sandbox unavailable — skipping nmap/nuclei/ffuf (start red-sandbox)")

        for action in followups:
            await self._execute_followup(action, sandbox_ok)

        report = self._build_report(findings, events, followups, scan_id, status)
        if self.settings.autonomous_llm_report and self._llm_configured():
            self._log("[autonomous] LLM executive summary…")
            try:
                summary = await chat_simple(
                    [
                        {
                            "role": "system",
                            "content": "You are a pentest lead. Summarize findings for an authorized assessment. Be concise.",
                        },
                        {
                            "role": "user",
                            "content": f"Target: {target}\n\n{report[:12000]}\n\nWrite 1-2 paragraph executive summary.",
                        },
                    ]
                )
                if summary:
                    report = summary.strip() + "\n\n---\n\n" + report
            except Exception as e:
                self._log(f"[warn] LLM summary failed: {e}")

        self.engagement.final_report = report
        self._log("\n" + "=" * 60)
        self._log("FINAL REPORT")
        self._log("=" * 60)
        for line in report.splitlines():
            self._log(line)

        self.engagement.status = "completed"
        audit_log(self.engagement.id, "autonomous_end", {"scan_id": scan_id, "findings": len(findings)})
        return self.engagement

    async def _sandbox_available(self) -> bool:
        probe = await sandbox_exec("echo webaudit_red_ok")
        if probe.get("error"):
            return False
        return probe.get("exit_code") == 0 or "webaudit_red_ok" in (probe.get("stdout") or "")

    async def _execute_followup(self, action: FollowUpAction, sandbox_ok: bool) -> None:
        self._log(f"[follow-up] {action.tool}: {action.reason}")
        if action.tool == "note":
            return

        if action.tool in ("nuclei_scan", "ffuf_dirs", "nmap_scan"):
            if not sandbox_ok:
                self._log("  → skipped (no sandbox)")
                return
            url = action.params.get("url") or self.engagement.target
            target = action.params.get("target") or url
            if action.tool == "nuclei_scan":
                result = await nuclei_scan(url)
            elif action.tool == "ffuf_dirs":
                result = await ffuf_dirs(url)
            else:
                result = await nmap_scan(target)
            out = (result.get("stdout") or result.get("stderr") or result.get("error") or "")[:1200]
            self._log(f"  → {out}")

    def _build_report(
        self,
        findings: list[dict[str, Any]],
        events: list[dict[str, Any]],
        followups: list[FollowUpAction],
        scan_id: str,
        scan_status: str,
    ) -> str:
        by_sev: dict[str, list[dict]] = {}
        for f in findings:
            sev = (f.get("severity") or "info").lower()
            by_sev.setdefault(sev, []).append(f)

        lines = [
            f"# Autonomous engagement report",
            f"",
            f"**Target:** {self.engagement.target}",
            f"**WEBAUDIT scan:** `{scan_id}` ({scan_status})",
            f"**Findings:** {len(findings)}",
            f"",
            "## Severity summary",
        ]
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in by_sev:
                lines.append(f"- **{sev}:** {len(by_sev[sev])}")

        lines.append("\n## Top findings\n")
        ranked = sorted(
            findings,
            key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
                (f.get("severity") or "info").lower(), 5
            ),
        )
        for f in ranked[:25]:
            lines.append(
                f"- **[{f.get('severity', '?').upper()}]** {f.get('title', 'Untitled')} "
                f"(`{f.get('category', '')}`)"
            )
            desc = (f.get("description") or "")[:300]
            if desc:
                lines.append(f"  - {desc}")

        lines.append("\n## Follow-up actions taken\n")
        for a in followups:
            lines.append(f"- **{a.tool}:** {a.reason}")

        lines.append("\n## Recent scan events\n")
        for e in events[-15:]:
            lines.append(f"- [{e.get('level', '?')}] {e.get('message', '')}")

        lines.append(f"\n---\nFull details: WEBAUDIT UI → /scans/{scan_id}")
        return "\n".join(lines)

    def _llm_configured(self) -> bool:
        if self.settings.ai_provider == "ollama":
            return True
        return bool(self.settings.openai_api_key)
