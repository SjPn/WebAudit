"""Sandboxed tool execution router — optional infra tools via Kali sandbox."""

from typing import Any, Callable, Awaitable

from app.logging_config import get_logger

logger = get_logger(__name__)

ToolHandler = Callable[..., Awaitable[Any]]

INFRA_TOOLS = frozenset({
    "sandbox_exec",
    "nmap_scan",
    "nuclei_scan",
})


class ToolRouter:
    """
    Routes agent tool calls to registered handlers.
    Shell via sandbox_exec only when infra tools are enabled in settings.
    """

    ALLOWED_TOOLS = frozenset({
        "list_endpoints",
        "get_finding",
        "list_findings",
        "prioritize_findings",
        "suggest_payloads",
        "generate_poc_request",
    })

    def __init__(self, extra_tools: frozenset[str] | None = None) -> None:
        self._extra = extra_tools or frozenset()
        self._handlers: dict[str, ToolHandler] = {}

    def _allowed(self) -> frozenset[str]:
        return self.ALLOWED_TOOLS | self._extra

    def register(self, name: str, handler: ToolHandler) -> None:
        if name not in self._allowed():
            raise ValueError(f"Tool '{name}' not in allowlist")
        self._handlers[name] = handler

    async def execute(self, tool_name: str, **kwargs: Any) -> Any:
        if tool_name not in self._allowed():
            raise PermissionError(f"Tool '{tool_name}' is not permitted (sandboxed)")
        if tool_name in ("shell", "exec", "system"):
            raise PermissionError("Shell execution is prohibited (use sandbox_exec when enabled)")

        handler = self._handlers.get(tool_name)
        if not handler:
            return {"error": f"Tool '{tool_name}' not registered"}
        logger.info("tool_execute", tool=tool_name, kwargs=list(kwargs.keys()))
        return await handler(**kwargs)
