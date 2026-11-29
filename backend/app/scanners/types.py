"""Shared scanner result types."""

from dataclasses import dataclass, field


@dataclass
class ScanFinding:
    title: str
    category: str
    severity: str
    description: str
    evidence: dict = field(default_factory=dict)
    reproduction_steps: list[str] = field(default_factory=list)
    confirmed: bool = True
    diagnostic: bool = False
