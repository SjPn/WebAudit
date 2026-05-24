"""Lightweight RAG over Vault markdown (BM25, no extra deps)."""

from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from app.config import get_settings

REPO_DATA = Path(__file__).resolve().parents[3] / "data" / "knowledge"
DEFAULT_INDEX = REPO_DATA / "rag_index.json"

TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{2,}")


def _tokenize(text: str) -> list[str]:
    return [t.lower() for t in TOKEN_RE.findall(text)]


@lru_cache(maxsize=1)
def _load_index() -> dict[str, Any]:
    settings = get_settings()
    path = Path(settings.rag_index_path).expanduser()
    if not path.is_file():
        path = DEFAULT_INDEX
    if not path.is_file():
        return {"chunks": [], "chunk_count": 0}
    return json.loads(path.read_text(encoding="utf-8"))


def search(query: str, *, top_k: int = 3) -> list[dict[str, str]]:
    """Return top chunks: {source, text, score}."""
    index = _load_index()
    chunks = index.get("chunks") or []
    if not chunks or not query.strip():
        return []

    q_tokens = _tokenize(query)
    if not q_tokens:
        return []

    q_tf: dict[str, int] = {}
    for t in q_tokens:
        q_tf[t] = q_tf.get(t, 0) + 1

    scored: list[tuple[float, dict]] = []
    for ch in chunks:
        text = ch.get("text") or ""
        c_tokens = ch.get("tokens") or _tokenize(text)
        if not c_tokens:
            continue
        c_tf: dict[str, int] = {}
        for t in c_tokens:
            c_tf[t] = c_tf.get(t, 0) + 1
        score = 0.0
        for t, qn in q_tf.items():
            if t in c_tf:
                score += qn * (1.0 + math.log1p(c_tf[t]))
        # Boost title/source keyword overlap
        src = (ch.get("source") or "").lower()
        for t in q_tokens:
            if t in src:
                score += 0.5
        if score > 0:
            scored.append((score, ch))

    scored.sort(key=lambda x: x[0], reverse=True)
    out: list[dict[str, str]] = []
    for score, ch in scored[:top_k]:
        out.append(
            {
                "source": ch.get("source", ""),
                "text": (ch.get("text") or "")[:1200],
                "score": str(round(score, 2)),
            }
        )
    return out


def format_vault_context(chunks: list[dict[str, str]]) -> str:
    if not chunks:
        return ""
    parts = ["## Контекст из вашей базы знаний (Vault)\n"]
    for i, ch in enumerate(chunks, 1):
        parts.append(f"### Источник {i}: {ch.get('source', 'vault')}\n{ch.get('text', '')}\n")
    return "\n".join(parts)


def build_query_for_finding(finding: dict) -> str:
    parts = [
        finding.get("title") or "",
        finding.get("category") or "",
        finding.get("severity") or "",
        str(finding.get("evidence") or "")[:500],
    ]
    return " ".join(parts)


def build_query_for_event(event: dict) -> str:
    detail = event.get("detail") or {}
    if isinstance(detail, str):
        try:
            detail = json.loads(detail)
        except json.JSONDecodeError:
            detail = {"raw": detail}
    parts = [
        event.get("message") or "",
        detail.get("module") or "",
        detail.get("step") or "",
        detail.get("reasoning") or "",
        detail.get("command") or "",
        str(detail.get("payload") or ""),
    ]
    return " ".join(parts)


def rag_context_for_finding(finding: dict, *, top_k: int = 3) -> str:
    if not get_settings().rag_enabled:
        return ""
    return format_vault_context(search(build_query_for_finding(finding), top_k=top_k))


def rag_context_for_event(event: dict, *, top_k: int = 3) -> str:
    if not get_settings().rag_enabled:
        return ""
    return format_vault_context(search(build_query_for_event(event), top_k=top_k))
