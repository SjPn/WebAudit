"""MCP stdio client (JSON-RPC) — CyberStrike ecosystem hook."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from webaudit_red.audit import audit_log


class MCPStdioClient:
    def __init__(self, name: str, command: str, args: list[str], env: dict[str, str] | None = None) -> None:
        self.name = name
        self.command = command
        self.args = args
        self.env = env or {}
        self._proc: asyncio.subprocess.Process | None = None
        self._id = 0

    async def start(self) -> None:
        self._proc = await asyncio.create_subprocess_exec(
            self.command,
            *self.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**__import__("os").environ, **self.env},
        )
        await self._initialize()

    async def stop(self) -> None:
        if self._proc and self._proc.returncode is None:
            self._proc.terminate()
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                self._proc.kill()

    async def _read_line(self) -> str:
        assert self._proc and self._proc.stdout
        line = await self._proc.stdout.readline()
        return line.decode("utf-8", errors="replace").strip()

    async def _request(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        msg = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        assert self._proc and self._proc.stdin
        self._proc.stdin.write((json.dumps(msg) + "\n").encode())
        await self._proc.stdin.drain()
        raw = await self._read_line()
        if not raw:
            return {"error": "empty response"}
        return json.loads(raw)

    async def _initialize(self) -> None:
        await self._request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {}})
        await self._request("notifications/initialized", {})

    async def list_tools(self) -> list[dict]:
        resp = await self._request("tools/list")
        return (resp.get("result") or {}).get("tools") or []

    async def call_tool(self, tool_name: str, arguments: dict) -> dict:
        resp = await self._request(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )
        return resp.get("result") or resp


class MCPManager:
    def __init__(self) -> None:
        from webaudit_red.config import get_settings

        self.settings = get_settings()
        try:
            self.servers: list[dict] = json.loads(self.settings.mcp_servers_json or "[]")
        except json.JSONDecodeError:
            self.servers = []
        self._clients: dict[str, MCPStdioClient] = {}

    def list_servers(self) -> list[dict]:
        return [{"name": s.get("name"), "command": s.get("command")} for s in self.servers]

    async def _get_client(self, server_name: str) -> MCPStdioClient | None:
        if server_name in self._clients:
            return self._clients[server_name]
        cfg = next((s for s in self.servers if s.get("name") == server_name), None)
        if not cfg:
            return None
        client = MCPStdioClient(
            server_name,
            cfg["command"],
            cfg.get("args") or [],
            cfg.get("env"),
        )
        await client.start()
        self._clients[server_name] = client
        return client

    async def call_tool(self, server: str, tool: str, arguments: str, engagement_id: str = "") -> dict:
        if not self.settings.mcp_enabled:
            return {"error": "MCP disabled", "hint": "Set RED_MCP_ENABLED=true"}

        try:
            args = json.loads(arguments) if arguments else {}
        except json.JSONDecodeError:
            args = {"raw": arguments}

        client = await self._get_client(server)
        if not client:
            return {"error": f"Unknown MCP server: {server}", "available": self.list_servers()}

        if engagement_id:
            audit_log(engagement_id, "mcp_call", {"server": server, "tool": tool})

        result = await client.call_tool(tool, args)
        return {"server": server, "tool": tool, "result": result}

    async def shutdown(self) -> None:
        for c in self._clients.values():
            await c.stop()
        self._clients.clear()
