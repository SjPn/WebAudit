"""Execute commands inside isolated Kali sandbox container."""

from __future__ import annotations

import asyncio
import re
import shlex

from webaudit_red.config import get_settings


def _is_blocked(command: str) -> str | None:
    settings = get_settings()
    cmd_l = command.lower()
    for blocked in settings.blocked_commands:
        if blocked.lower() in cmd_l:
            return blocked
    if re.search(r"\brm\s+-rf\s+/", cmd_l):
        return "rm -rf /"
    return None


async def sandbox_exec(command: str) -> dict:
    """
    Run command via `docker exec` in sandbox container.
    On bare metal without Docker, falls back to dry-run message.
    """
    settings = get_settings()
    blocked = _is_blocked(command)
    if blocked:
        return {"error": f"Command blocked by policy: {blocked}", "stdout": "", "stderr": "", "exit_code": -1}

    container = settings.sandbox_container
    timeout = settings.sandbox_exec_timeout

    # docker exec -i <container> bash -lc "<command>"
    args = [
        "docker",
        "exec",
        container,
        "bash",
        "-lc",
        command,
    ]

    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return {
            "stdout": (stdout_b or b"").decode("utf-8", errors="replace")[:12000],
            "stderr": (stderr_b or b"").decode("utf-8", errors="replace")[:4000],
            "exit_code": proc.returncode,
            "container": container,
        }
    except FileNotFoundError:
        return {
            "error": "docker CLI not found — start stack with docker-compose.red.yml",
            "hint": shlex.join(args),
        }
    except asyncio.TimeoutError:
        return {"error": f"Timeout after {timeout}s", "exit_code": -1}
    except Exception as e:
        return {"error": str(e), "hint": f"Is container '{container}' running?"}
