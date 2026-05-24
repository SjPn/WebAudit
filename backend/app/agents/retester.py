"""Retester agent — validates findings and suggests reproduction (CAI / HackerOne pattern)."""

from app.ai.memory import MemoryEngine
from app.ai.providers import LLMProvider


class RetesterAgent:
    def __init__(self, llm: LLMProvider, memory: MemoryEngine) -> None:
        self.llm = llm
        self.memory = memory

    async def retest_finding(self, finding: dict, target_url: str) -> str:
        prompt = f"""You are a security retester agent. Validate this finding for a bug bounty report.

Target: {target_url}
Title: {finding.get('title')}
Category: {finding.get('category')}
Severity: {finding.get('severity')}
Evidence: {finding.get('evidence')}

Respond with:
1. VALID / LIKELY_FP / NEEDS_MANUAL — one word verdict
2. 3-step reproduction checklist
3. Suggested fix
Keep under 400 words."""
        self.memory.add("user", prompt)
        out = await self.llm.complete(prompt, system="You are a meticulous security retester.")
        self.memory.add("assistant", out)
        return out
