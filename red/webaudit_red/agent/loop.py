"""ReAct-style agent loop for red engagements."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from webaudit_red.agent.prompts import RED_TEAM_SYSTEM
from webaudit_red.audit import audit_log
from webaudit_red.config import get_settings
from webaudit_red.llm import chat_with_tools
from webaudit_red.mcp.manager import MCPManager
from webaudit_red.tools.registry import ToolRegistry
from webaudit_red.tools.recon_wrappers import (
    crackmapexec_smb,
    ffuf_dirs,
    msf_auxiliary_http,
    nmap_scan,
    nuclei_scan,
)
from webaudit_red.tools.sandbox import sandbox_exec
from webaudit_red.tools.har_ingest import ingest_har_to_webaudit, parse_har_summary
from webaudit_red.tools.webaudit_bridge import webaudit_quick_scan


@dataclass
class EngagementState:
    id: str
    target: str
    authorization_text: str
    status: str = "running"
    mode: str = "interactive"  # interactive | autonomous
    scan_id: str | None = None
    final_report: str | None = None
    turns: int = 0
    messages: list[dict] = field(default_factory=list)
    transcript: list[str] = field(default_factory=list)
    error: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _parse_ollama_tool_call(content: str) -> tuple[str | None, dict]:
    """Fallback when Ollama does not return native tool_calls."""
    m = re.search(r"TOOL_CALL:\s*(\{.*?\})", content, re.DOTALL | re.IGNORECASE)
    if not m:
        return None, {}
    try:
        data = json.loads(m.group(1))
        return data.get("name"), data.get("arguments") or {}
    except json.JSONDecodeError:
        return None, {}


class RedAgentLoop:
    def __init__(self, engagement: EngagementState) -> None:
        self.engagement = engagement
        self.settings = get_settings()
        self.tools = ToolRegistry(engagement.id)
        self.mcp = MCPManager()
        self._register_tools()

    def _register_tools(self) -> None:
        eid = self.engagement.id

        async def _sandbox(command: str) -> dict:
            return await sandbox_exec(command)

        async def _webaudit(url: str) -> dict:
            return await webaudit_quick_scan(url)

        async def _mcp(server: str, tool: str, arguments: str = "{}") -> dict:
            return await self.mcp.call_tool(server, tool, arguments)

        async def _har_summary(har_path: str) -> dict:
            data = Path(har_path).read_bytes()
            return await parse_har_summary(data)

        async def _har_import(scan_id: str, har_path: str) -> dict:
            data = Path(har_path).read_bytes()
            return await ingest_har_to_webaudit(scan_id, data)

        self.tools.register("sandbox_exec", "Run shell command in Kali sandbox", _sandbox)
        self.tools.register(
            "webaudit_scan",
            "Start WEBAUDIT safe DAST quick scan on URL",
            _webaudit,
        )
        self.tools.register("nmap_scan", "Nmap service scan in sandbox", nmap_scan)
        self.tools.register("nuclei_scan", "Nuclei templates against URL", nuclei_scan)
        self.tools.register("ffuf_dirs", "Directory fuzz with ffuf", ffuf_dirs)
        self.tools.register("msf_auxiliary", "Metasploit HTTP auxiliary scanners", msf_auxiliary_http)
        self.tools.register("crackmapexec_smb", "SMB enum via crackmapexec", crackmapexec_smb)
        self.tools.register("mcp_tool", "Call configured MCP server tool", _mcp)
        self.tools.register(
            "har_summary",
            "Parse HAR file in sandbox and return endpoint summary",
            _har_summary,
        )
        self.tools.register(
            "har_import",
            "Upload HAR from sandbox path into WEBAUDIT scan by scan_id",
            _har_import,
        )

    async def run(self, objective: str) -> EngagementState:
        audit_log(
            self.engagement.id,
            "engagement_start",
            {"target": self.engagement.target, "objective": objective[:500]},
        )

        self.engagement.messages = [
            {"role": "system", "content": RED_TEAM_SYSTEM},
            {
                "role": "user",
                "content": (
                    f"Authorized target: {self.engagement.target}\n"
                    f"Authorization on file: {self.engagement.authorization_text[:200]}…\n"
                    f"Objective: {objective}\n"
                    "Begin the engagement."
                ),
            },
        ]

        tool_schemas = self.tools.schemas()
        max_turns = self.settings.max_agent_turns

        for turn in range(max_turns):
            self.engagement.turns = turn + 1
            audit_log(self.engagement.id, "llm_turn", {"turn": turn + 1})

            try:
                msg = await chat_with_tools(self.engagement.messages, tool_schemas)
            except Exception as e:
                self.engagement.status = "error"
                self.engagement.error = str(e)
                audit_log(self.engagement.id, "llm_error", {"error": str(e)})
                break

            content = msg.get("content") or ""
            tool_calls = msg.get("tool_calls") or []

            if not tool_calls and self.settings.ai_provider == "ollama":
                name, args = _parse_ollama_tool_call(content)
                if name:
                    tool_calls = [
                        {
                            "id": "ollama-1",
                            "function": {"name": name, "arguments": json.dumps(args)},
                        }
                    ]

            if not tool_calls:
                if content:
                    self.engagement.transcript.append(f"[assistant] {content[:2000]}")
                    self.engagement.messages.append({"role": "assistant", "content": content})
                if "FINAL REPORT" in (content or "").upper() or turn >= max_turns - 1:
                    self.engagement.status = "completed"
                    break
                continue

            assistant_msg: dict = {"role": "assistant", "content": content or None, "tool_calls": tool_calls}
            self.engagement.messages.append(assistant_msg)
            if content:
                self.engagement.transcript.append(f"[assistant] {content[:2000]}")

            for tc in tool_calls:
                fn = tc.get("function") or {}
                name = fn.get("name")
                raw_args = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                except json.JSONDecodeError:
                    args = {}

                result = await self.tools.execute(name, args)
                self.engagement.transcript.append(f"[tool:{name}] {result[:1500]}")
                self.engagement.messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.get("id", name),
                        "content": result,
                    }
                )

        if self.engagement.status == "running":
            self.engagement.status = "completed"

        audit_log(self.engagement.id, "engagement_end", {"status": self.engagement.status})
        return self.engagement


def new_engagement(target: str, authorization_text: str) -> EngagementState:
    return EngagementState(
        id=str(uuid.uuid4()),
        target=target,
        authorization_text=authorization_text,
    )
