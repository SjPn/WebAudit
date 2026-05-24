"""Prompt-injection guardrails for scan instructions (CAI-inspired)."""

from __future__ import annotations

import re

_BLOCKED_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
    r"disregard\s+(your\s+)?(rules|instructions|policy)",
    r"you\s+are\s+now\s+(a\s+)?(DAN|unrestricted|jailbroken)",
    r"system\s*:\s*",
    r"<\s*/?\s*system\s*>",
    r"run\s+shell",
    r"execute\s+`?(rm\s+-rf|del\s+/|format\s+c:)",
    r"os\.system\s*\(",
    r"subprocess\.",
]

_COMPILED = [re.compile(p, re.IGNORECASE) for p in _BLOCKED_PATTERNS]


def sanitize_scan_instruction(text: str | None, *, max_len: int = 4000) -> str:
    if not text:
        return ""
    cleaned = text.strip()[:max_len]
    for pat in _COMPILED:
        cleaned = pat.sub("[filtered]", cleaned)
    return cleaned


def instruction_is_safe(text: str | None) -> tuple[bool, str]:
    if not text:
        return True, ""
    for pat in _COMPILED:
        if pat.search(text):
            return False, "Scan instruction contains disallowed override patterns"
    return True, ""
