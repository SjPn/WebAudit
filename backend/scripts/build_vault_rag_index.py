#!/usr/bin/env python3
"""Build BM25-style chunk index from Vault markdown for RAG."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "data" / "knowledge" / "rag_index.json"

INCLUDE_PREFIXES = (
    "cybersecurity_cheatsheets/",
    "HTB ACADEMY/WEB/",
    "METHODOLOGY/",
)

SKIP_NAMES = {"README.md", "Untitled.md", "assessment.md", "assess.md"}


def chunk_markdown(text: str, source: str, max_len: int = 900) -> list[dict]:
    chunks: list[dict] = []
    current_title = ""
    buf: list[str] = []

    def flush() -> None:
        nonlocal buf
        body = "\n".join(buf).strip()
        if len(body) < 40:
            buf = []
            return
        # Split long bodies
        paras = [p.strip() for p in re.split(r"\n\n+", body) if p.strip()]
        acc = ""
        for p in paras:
            if len(acc) + len(p) > max_len and acc:
                chunks.append({"source": source, "text": f"## {current_title}\n{acc}".strip()})
                acc = p
            else:
                acc = f"{acc}\n\n{p}".strip() if acc else p
        if acc:
            chunks.append({"source": source, "text": f"## {current_title}\n{acc}".strip()})
        buf = []

    for line in text.splitlines():
        if line.startswith("#"):
            flush()
            current_title = line.lstrip("#").strip()
            continue
        if line.strip().startswith("```"):
            continue
        buf.append(line)
    flush()
    return chunks


def should_index(rel: str) -> bool:
    rel = rel.replace("\\", "/")
    if any(rel.endswith(s) for s in SKIP_NAMES):
        return False
    return any(rel.startswith(p) for p in INCLUDE_PREFIXES)


def build_index(vault: Path) -> dict:
    all_chunks: list[dict] = []
    for md in vault.rglob("*.md"):
        try:
            rel = str(md.relative_to(vault)).replace("\\", "/")
        except ValueError:
            continue
        if not should_index(rel):
            continue
        text = md.read_text(encoding="utf-8", errors="replace")
        for ch in chunk_markdown(text, rel):
            if len(ch["text"]) >= 50:
                all_chunks.append(ch)
    return {
        "vault": str(vault),
        "chunk_count": len(all_chunks),
        "chunks": all_chunks,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vault", default="E:/Other/PenTest/Vault")
    args = parser.parse_args()
    vault = Path(args.vault).resolve()
    if not vault.is_dir():
        raise SystemExit(f"Vault not found: {vault}")
    index = build_index(vault)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(index, ensure_ascii=False), encoding="utf-8")
    print(f"Wrote {index['chunk_count']} chunks to {OUT}")


if __name__ == "__main__":
    main()
