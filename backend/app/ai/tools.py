"""Sandboxed tool execution router — no shell access."""

from typing import Any, Callable, Awaitable

from app.logging_config import get_logger

logger = get_logger(__name__)

ToolHandler = Callable[..., Awaitable[Any]]


class ToolRouter:
    """
    Routes agent tool calls to registered handlers.
    Shell execution is explicitly NOT supported.
    """

    ALLOWED_TOOLS = frozenset({
        "list_endpoints",
        "get_finding",
        "list_findings",
        "prioritize_findings",
        "suggest_payloads",
        "generate_poc_request",
    })

    def __init__(self) -> None:
        self._handlers: dict[str, ToolHandler] = {}

    def register(self, name: str, handler: ToolHandler) -> None:
        if name not in self.ALLOWED_TOOLS:
            raise ValueError(f"Tool '{name}' not in allowlist")
        self._handlers[name] = handler

    async def execute(self, tool_name: str, **kwargs: Any) -> Any:
        if tool_name not in self.ALLOWED_TOOLS:
            raise PermissionError(f"Tool '{tool_name}' is not permitted (sandboxed)")
        if tool_name == "shell" or tool_name == "exec" or tool_name == "system":
            raise PermissionError("Shell execution is prohibited")

        handler = self._handlers.get(tool_name)
        if not handler:
            return {"error": f"Tool '{tool_name}' not registered"}
        logger.info("tool_execute", tool=tool_name, kwargs=list(kwargs.keys()))
        return await handler(**kwargs)
