"""Tool registry for red agent — sandbox-only execution."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable

from webaudit_red.audit import audit_log

ToolFn = Callable[..., Awaitable[Any]]


class ToolRegistry:
    def __init__(self, engagement_id: str) -> None:
        self.engagement_id = engagement_id
        self._tools: dict[str, tuple[str, ToolFn]] = {}

    def register(self, name: str, description: str, fn: ToolFn) -> None:
        self._tools[name] = (description, fn)

    def schemas(self) -> list[dict]:
        """OpenAI function-calling style tool list."""
        out = []
        for name, (desc, _) in self._tools.items():
            out.append(
                {
                    "type": "function",
                    "function": {
                        "name": name,
                        "description": desc,
                        "parameters": {
                            "type": "object",
                            "properties": self._params_for(name),
                            "required": list(self._params_for(name).keys())[:1] or [],
                        },
                    },
                }
            )
        return out

    def _params_for(self, name: str) -> dict:
        mapping = {
            "sandbox_exec": {
                "command": {"type": "string", "description": "Shell command to run inside Kali sandbox"},
            },
            "webaudit_scan": {
                "url": {"type": "string", "description": "Target URL for WEBAUDIT quick scan"},
            },
            "nmap_scan": {
                "target": {"type": "string", "description": "Host or IP for nmap -sV -sC"},
            },
            "nuclei_scan": {
                "url": {"type": "string", "description": "URL for nuclei -u"},
            },
            "ffuf_dirs": {
                "url": {"type": "string", "description": "Base URL for directory fuzz"},
            },
            "mcp_tool": {
                "server": {"type": "string", "description": "MCP server name"},
                "tool": {"type": "string", "description": "Tool name"},
                "arguments": {"type": "string", "description": "JSON object of arguments"},
            },
            "har_summary": {
                "har_path": {"type": "string", "description": "Path to HAR file inside sandbox"},
            },
            "har_import": {
                "scan_id": {"type": "string", "description": "WEBAUDIT scan UUID"},
                "har_path": {"type": "string", "description": "Path to HAR file inside sandbox"},
            },
        }
        return mapping.get(name, {"input": {"type": "string"}})

    async def execute(self, name: str, arguments: dict[str, Any]) -> str:
        if name not in self._tools:
            return json.dumps({"error": f"Unknown tool: {name}"})
        audit_log(self.engagement_id, "tool_call", {"tool": name, "arguments": arguments})
        _, fn = self._tools[name]
        try:
            result = await fn(**arguments)
            audit_log(self.engagement_id, "tool_result", {"tool": name, "ok": True})
            return json.dumps(result) if not isinstance(result, str) else result
        except Exception as e:
            audit_log(self.engagement_id, "tool_error", {"tool": name, "error": str(e)})
            return json.dumps({"error": str(e)})
