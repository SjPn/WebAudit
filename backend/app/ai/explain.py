"""RAG-backed explanation for a single scan event."""

from __future__ import annotations

import json
from typing import Any

from app.ai.providers import get_rag_llm_provider
from app.config import get_settings
from app.knowledge.rag import build_query_for_event, format_vault_context, search

settings = get_settings()


async def explain_scan_event(event: dict[str, Any]) -> dict[str, Any]:
    """Return {explanation, sources, model}."""
    query = build_query_for_event(event)
    sources = search(query, top_k=3) if settings.rag_enabled else []
    vault_ctx = format_vault_context(sources)

    if not settings.ai_enabled():
        return {
            "explanation": "[AI disabled] Enable AI_PROVIDER=ollama in .env.",
            "sources": sources,
            "model": None,
        }

    llm = get_rag_llm_provider()
    model = getattr(llm, "model", settings.ollama_rag_model or settings.ollama_model)

    detail = event.get("detail") or {}
    system = (
        "You are a web penetration test assistant for AUTHORIZED testing only. "
        "Explain scan events clearly: what was tested, what the result means, "
        "false-positive hints, and 2-4 manual follow-up checks. "
        "Use Vault knowledge when provided. Answer in Russian if the event message is Russian."
    )
    prompt = (
        f"Event type: {event.get('event_type')}\n"
        f"Message: {event.get('message')}\n"
        f"Detail JSON:\n{json.dumps(detail, ensure_ascii=False)[:3500]}\n\n"
        f"{vault_ctx}\n\n"
        "Give a concise explanation (3-6 short paragraphs or bullets)."
    )
    text = await llm.complete(prompt, system=system)
    return {"explanation": text, "sources": sources, "model": model}
