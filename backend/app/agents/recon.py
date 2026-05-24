"""Recon agent — analyzes discovered attack surface."""

from app.agents.base import BaseAgent


class ReconAgent(BaseAgent):
    agent_type = "recon"

    def _system_prompt(self) -> str:
        return (
            "You are a reconnaissance analysis agent. Analyze discovered endpoints, "
            "forms, APIs, and technologies. Suggest high-value targets for deeper testing."
        )

    async def analyze_surface(self, endpoints: list[dict]) -> str:
        summary = "\n".join(
            f"- {e.get('method', 'GET')} {e.get('url', '?')} tags={e.get('tags', [])}"
            for e in endpoints[:50]
        )
        context = f"Discovered {len(endpoints)} endpoints:\n{summary}\n\nAnalyze attack surface."
        return await self.run(context)
