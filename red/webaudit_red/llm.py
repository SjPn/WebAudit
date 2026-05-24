"""LLM for red agent (OpenAI-compatible + Ollama)."""

from __future__ import annotations

import json
from typing import Any

import httpx

from webaudit_red.config import get_settings


async def chat_with_tools(
    messages: list[dict],
    tools: list[dict],
) -> dict[str, Any]:
    settings = get_settings()

    if settings.ai_provider == "ollama":
        return await _ollama_chat(messages, tools)
    return await _openai_chat(messages, tools)


async def _openai_chat(messages: list[dict], tools: list[dict]) -> dict:
    settings = get_settings()
    if not settings.openai_api_key:
        return {
            "role": "assistant",
            "content": "[RED] Set RED_OPENAI_API_KEY or RED_AI_PROVIDER=ollama",
        }

    payload: dict = {"model": settings.openai_model, "messages": messages, "temperature": 0.2}
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"

    headers = {"Authorization": f"Bearer {settings.openai_api_key}"}
    base = (settings.openai_base_url or "https://api.openai.com/v1").rstrip("/")

    async with httpx.AsyncClient(timeout=120.0) as client:
        r = await client.post(f"{base}/chat/completions", json=payload, headers=headers)
        r.raise_for_status()
        data = r.json()
        msg = data["choices"][0]["message"]
        return msg


async def _ollama_chat(messages: list[dict], tools: list[dict]) -> dict:
    settings = get_settings()
    # Ollama tool calling — simplified: no tools, merge tool desc into system
    system_extra = ""
    if tools:
        system_extra = "\nAvailable tools (request via JSON block TOOL_CALL):\n"
        system_extra += json.dumps([t["function"]["name"] for t in tools])

    ollama_messages = []
    for m in messages:
        ollama_messages.append({"role": m["role"], "content": m.get("content") or ""})

    if system_extra and ollama_messages and ollama_messages[0]["role"] != "system":
        ollama_messages.insert(0, {"role": "system", "content": system_extra})

    payload = {
        "model": settings.ollama_model,
        "messages": ollama_messages,
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 2048},
    }
    if "qwen3" in settings.ollama_model.lower():
        payload["think"] = False

    async with httpx.AsyncClient(timeout=httpx.Timeout(300.0, connect=30.0)) as client:
        r = await client.post(f"{settings.ollama_base_url.rstrip('/')}/api/chat", json=payload)
        r.raise_for_status()
        content = r.json().get("message", {}).get("content", "")
        return {"role": "assistant", "content": content}


async def chat_simple(messages: list[dict]) -> str:
    """Single completion without tools (autonomous report summary)."""
    msg = await chat_with_tools(messages, [])
    return (msg.get("content") or "").strip()
