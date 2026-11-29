"""Agent orchestration layer."""

from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.agents.planner import PlannerAgent
from app.agents.recon import ReconAgent
from app.agents.reporting import ReportingAgent
from app.agents.retester import RetesterAgent
from app.agents.vulnerability import VulnerabilityAgent
from app.ai.guardrails import sanitize_scan_instruction
from app.ai.memory import MemoryEngine
from app.ai.providers import get_llm_provider, get_rag_llm_provider
from app.ai.tool_handlers import register_scan_tools
from app.ai.tools import INFRA_TOOLS, ToolRouter
from app.config import get_settings
from app.logging_config import get_logger
from app.storage.models import AINote

settings = get_settings()

logger = get_logger(__name__)


class AgentOrchestrator:
    def __init__(self, db: AsyncSession, scan_id: str, *, target_url: str | None = None) -> None:
        self.db = db
        self.scan_id = scan_id
        self.llm = get_llm_provider()
        self.rag_llm = get_rag_llm_provider()
        self.memory = MemoryEngine()
        extra = (
            INFRA_TOOLS
            if settings.infra_sandbox_enabled and settings.infra_ai_tools_enabled
            else frozenset()
        )
        self.tools = ToolRouter(extra_tools=extra)
        register_scan_tools(self.tools, db, scan_id, target_url=target_url)
        self.planner = PlannerAgent(self.llm, self.memory)
        self.recon = ReconAgent(self.llm, self.memory)
        self.vuln = VulnerabilityAgent(self.rag_llm, self.memory)
        self.retester = RetesterAgent(self.llm, self.memory)
        self.reporter = ReportingAgent(self.rag_llm, self.memory)

    async def _save_note(
        self,
        agent_type: str,
        content: str,
        metadata: dict | None = None,
        *,
        commit: bool = False,
    ) -> None:
        note = AINote(
            scan_id=self.scan_id,
            agent_type=agent_type,
            content=content,
            metadata_=metadata or {},
        )
        self.db.add(note)
        await self.db.flush()
        if commit:
            await self.db.commit()

    async def run_full_analysis(
        self,
        target_url: str,
        safe_mode: bool,
        endpoints: list[dict],
        findings: list[dict],
        on_progress: Callable[[str, float, str], Awaitable[None]] | None = None,
        max_findings: int | None = None,
        scan_instruction: str | None = None,
    ) -> dict[str, str]:
        results: dict[str, str] = {}
        cap = max_findings if max_findings is not None else settings.ollama_max_findings
        if settings.ai_provider == "openai":
            cap = max(cap, 8)
        subset = findings[:cap]
        total_steps = 3 + len(subset) + (1 if findings else 0)
        step_i = 0

        async def tick(step: str, detail: str) -> None:
            nonlocal step_i
            step_i += 1
            pct = min(95.0, (step_i / max(total_steps, 1)) * 100.0)
            if on_progress:
                await on_progress(step, pct, detail)

        safe_instruction = sanitize_scan_instruction(scan_instruction)

        await tick("planner", f"Building test plan for {target_url}…")
        endpoint_summary = await self.tools.execute("list_endpoints")
        plan = await self.planner.create_plan(
            target_url, safe_mode, scan_instruction=safe_instruction
        )
        if isinstance(endpoint_summary, list) and endpoint_summary:
            plan += f"\n\n[Tool] {len(endpoint_summary)} endpoints available for testing."
        results["plan"] = plan
        await self._save_note("planner", plan, commit=True)

        if endpoints:
            await tick("recon", f"Analyzing attack surface ({len(endpoints)} endpoints)…")
            recon = await self.recon.analyze_surface(endpoints)
            results["recon"] = recon
            await self._save_note("recon", recon, commit=True)

        for i, finding in enumerate(subset, start=1):
            title = finding.get("title", finding.get("category", "finding"))
            await tick(
                "vulnerability",
                f"LLM review {i}/{len(subset)}: {title[:80]}",
            )
            analysis = await self.vuln.analyze_finding(finding)
            key = f"analysis_{finding.get('id', 'unknown')}"
            results[key] = analysis
            await self._save_note(
                "vulnerability",
                analysis,
                {"finding_id": finding.get("id"), "title": title},
                commit=True,
            )

        # Retester pass on top critical/high (CAI Retester / HackerOne pattern)
        for finding in subset[:2]:
            sev = (finding.get("severity") or "").lower()
            if sev not in ("critical", "high"):
                continue
            await tick("retester", f"Retesting: {finding.get('title', '')[:60]}")
            retest = await self.retester.retest_finding(finding, target_url)
            key = f"retest_{finding.get('id', 'unknown')}"
            results[key] = retest
            await self._save_note(
                "retester",
                retest,
                {"finding_id": finding.get("id")},
                commit=True,
            )

        if findings:
            await tick("prioritization", "Ranking findings by risk…")
            priority = await self.vuln.prioritize(findings)
            results["prioritization"] = priority
            await self._save_note("vulnerability", priority, {"type": "prioritization"}, commit=True)

        await tick("reporting", "Writing executive summary…")
        summary = await self.reporter.generate_executive_summary(
            target_url, findings, "N/A"
        )
        results["executive_summary"] = summary
        await self._save_note("reporting", summary, commit=True)

        if on_progress:
            await on_progress("done", 100.0, "Analysis complete")

        logger.info("ai_analysis_complete", scan_id=self.scan_id, steps=step_i)
        return results
