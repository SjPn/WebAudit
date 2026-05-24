"""Base agent class."""

from app.ai.memory import MemoryEngine
from app.ai.providers import LLMProvider


class BaseAgent:
    agent_type: str = "base"

    def __init__(self, llm: LLMProvider, memory: MemoryEngine) -> None:
        self.llm = llm
        self.memory = memory

    async def run(self, context: str) -> str:
        system = self._system_prompt()
        self.memory.add("system", system)
        self.memory.add("user", context)
        response = await self.llm.complete(context, system=system)
        self.memory.add("assistant", response, {"agent": self.agent_type})
        return response

    def _system_prompt(self) -> str:
        return (
            "You are a senior cybersecurity engineer performing AUTHORIZED security testing only. "
            "Never suggest attacks on out-of-scope targets. Focus on accurate vulnerability analysis."
        )
