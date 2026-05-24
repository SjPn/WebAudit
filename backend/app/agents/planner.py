"""Planner agent — creates scan task plans."""

from app.agents.base import BaseAgent


class PlannerAgent(BaseAgent):
    agent_type = "planner"

    def _system_prompt(self) -> str:
        return (
            "You are a penetration test planning agent. Given target info and scope, "
            "create a phased testing plan: reconnaissance, crawling, fuzzing, secret discovery, "
            "JS analysis, and reporting. Prioritize based on discovered technologies. "
            "Respect safe_mode and manual_approval settings."
        )

    async def create_plan(
        self,
        target_url: str,
        safe_mode: bool,
        technologies: list[str] | None = None,
        scan_instruction: str | None = None,
    ) -> str:
        instruction_block = ""
        if scan_instruction:
            instruction_block = f"\nOperator instructions (prioritize these):\n{scan_instruction}\n"
        context = (
            f"Target: {target_url}\n"
            f"Safe mode: {safe_mode}\n"
            f"Technologies: {', '.join(technologies or ['unknown'])}\n"
            f"{instruction_block}\n"
            "Create a concise phased testing plan with priorities."
        )
        return await self.run(context)
