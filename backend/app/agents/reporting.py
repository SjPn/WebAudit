"""Reporting agent — generates executive summaries."""

from app.agents.base import BaseAgent
from app.knowledge.rag import format_vault_context, search


class ReportingAgent(BaseAgent):
    agent_type = "reporting"

    def _system_prompt(self) -> str:
        return (
            "You are a security report writer. Generate clear executive summaries "
            "for authorized penetration test reports. Include risk ratings, "
            "business impact, and prioritized remediation roadmap."
        )

    async def generate_executive_summary(
        self,
        target: str,
        findings: list[dict],
        scan_duration: str,
    ) -> str:
        by_sev: dict[str, int] = {}
        for f in findings:
            sev = str(f.get("severity", "info"))
            by_sev[sev] = by_sev.get(sev, 0) + 1

        top_titles = " ".join(
            f"{f.get('title', '')} {f.get('category', '')}" for f in findings[:8]
        )
        vault = format_vault_context(search(top_titles or target, top_k=3))

        context = (
            f"Target: {target}\n"
            f"Duration: {scan_duration}\n"
            f"Findings by severity: {by_sev}\n"
            f"Total findings: {len(findings)}\n\n"
        )
        if vault:
            context += f"{vault}\n\n"
        context += (
            "Write an executive summary (2-3 paragraphs) and top 5 remediation priorities. "
            "For each major finding type, briefly explain risk and what the team should do next."
        )
        return await self.run(context)
