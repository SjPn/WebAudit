#!/usr/bin/env python3
"""Parse METHODOLOGY/Checklist.md into web_checklist.json for UI."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "data" / "methodology" / "web_checklist.json"

# Sections most relevant after automated DAST / fuzz
WEB_SECTIONS = frozenset(
    {
        "small scope",
        "input handling",
        "user management",
        "registration",
        "authentication",
        "session",
        "profile/account details",
        "forgot/reset password",
    }
)

ITEM_RE = re.compile(r"^\*\s+\[\s*\]\s+(.+)$")
SECTION_RE = re.compile(r"^##+\s+(.+)$")


def parse_checklist(path: Path) -> dict:
    text = path.read_text(encoding="utf-8", errors="replace")
    sections: list[dict] = []
    current_title: str | None = None
    current_items: list[str] = []

    def flush() -> None:
        nonlocal current_title, current_items
        if not current_title or not current_items:
            current_title, current_items = None, []
            return
        key = current_title.lower().strip()
        if any(key == s or s in key for s in WEB_SECTIONS):
            sections.append({"title": current_title, "items": current_items.copy()})
        current_title, current_items = None, []

    for line in text.splitlines():
        sm = SECTION_RE.match(line.strip())
        if sm:
            flush()
            current_title = sm.group(1).strip()
            continue
        im = ITEM_RE.match(line.strip())
        if im and current_title:
            item = im.group(1).strip()
            item = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", item)
            current_items.append(item)

    flush()
    return {"sections": sections, "source": str(path)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--vault",
        default="E:/Other/PenTest/Vault/METHODOLOGY/Checklist.md",
    )
    args = parser.parse_args()
    path = Path(args.vault).resolve()
    if not path.is_file():
        raise SystemExit(f"Not found: {path}")
    data = parse_checklist(path)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    total = sum(len(s["items"]) for s in data["sections"])
    print(f"Wrote {len(data['sections'])} sections, {total} items -> {OUT}")


if __name__ == "__main__":
    main()
