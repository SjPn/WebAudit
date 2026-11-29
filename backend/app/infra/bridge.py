"""Bridge to WEBAUDIT-Red Kali sandbox (docker exec)."""

from __future__ import annotations

import asyncio
import re
import shlex
from typing import Any

from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)

_BLOCKED_SUBSTRINGS = (
    "rm -rf /",
    "mkfs",
    ":(){ :|:& };:",
    "shutdown",
    "reboot",
    "halt",
)


def _blocked(command: str) -> str | None:
    cmd_l = command.lower()
    for b in _BLOCKED_SUBSTRINGS:
        if b in cmd_l:
            return b
    if re.search(r"\brm\s+-rf\s+/", cmd_l):
        return "rm -rf /"
    return None


async def sandbox_exec(command: str, *, timeout: int | None = None) -> dict[str, Any]:
    """Run shell in Kali container via docker exec."""
    settings = get_settings()
    if not settings.infra_sandbox_enabled:
        return {
            "error": "Infra sandbox disabled. Set INFRA_SANDBOX_ENABLED=true and start docker-compose.red.yml",
            "stdout": "",
            "stderr": "",
            "exit_code": -1,
        }
    blocked = _blocked(command)
    if blocked:
        return {"error": f"Command blocked: {blocked}", "exit_code": -1}

    container = settings.infra_sandbox_container
    tout = timeout or settings.infra_sandbox_timeout
    args = ["docker", "exec", container, "bash", "-lc", command]

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=tout)
        return {
            "stdout": (stdout_b or b"").decode("utf-8", errors="replace")[:16000],
            "stderr": (stderr_b or b"").decode("utf-8", errors="replace")[:6000],
            "exit_code": proc.returncode or 0,
            "container": container,
        }
    except FileNotFoundError:
        return {
            "error": "docker CLI not found. Run: docker compose -f docker-compose.red.yml up -d red-sandbox",
            "hint": shlex.join(args),
            "exit_code": -1,
        }
    except asyncio.TimeoutError:
        if proc is not None:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        return {"error": f"Timeout after {tout}s", "exit_code": -1}
    except Exception as e:
        logger.warning("infra_sandbox_exec_failed", error=str(e))
        return {"error": str(e), "hint": f"Is '{container}' running?", "exit_code": -1}
