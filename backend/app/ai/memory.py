"""Memory and context engine for AI agents."""

from dataclasses import dataclass, field


@dataclass
class MemoryEntry:
    role: str
    content: str
    metadata: dict = field(default_factory=dict)


class MemoryEngine:
    """Sliding-window context store for agent conversations."""

    def __init__(self, max_entries: int = 50) -> None:
        self.max_entries = max_entries
        self.entries: list[MemoryEntry] = []

    def add(self, role: str, content: str, metadata: dict | None = None) -> None:
        self.entries.append(MemoryEntry(role=role, content=content, metadata=metadata or {}))
        if len(self.entries) > self.max_entries:
            self.entries = self.entries[-self.max_entries :]

    def get_context(self, last_n: int = 20) -> str:
        recent = self.entries[-last_n:]
        return "\n\n".join(f"[{e.role}]: {e.content}" for e in recent)

    def get_findings_summary(self, findings: list[dict]) -> str:
        if not findings:
            return "No findings yet."
        lines = []
        for f in findings[:30]:
            lines.append(
                f"- [{f.get('severity', '?')}] {f.get('category', '?')}: {f.get('title', '?')}"
            )
        return "\n".join(lines)

    def clear(self) -> None:
        self.entries.clear()
