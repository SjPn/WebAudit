#!/usr/bin/env python3
"""
Extract curl / ffuf / sqlmap commands from Vault HTB machine writeups.

Usage:
  python backend/scripts/import_vault_playbooks.py --vault "E:/Other/PenTest/Vault"
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
OUT = REPO / "data" / "playbooks" / "machine_commands.json"

TOOL_RE = re.compile(r"\b(curl|ffuf|sqlmap)\b", re.I)
CODE_BLOCK = re.compile(r"```(?:bash|shell|sh|zsh|powershell)?\s*\n(.*?)```", re.S | re.I)
INLINE_CMD = re.compile(
    r"^\s*(curl|ffuf|sqlmap)\s+.+$",
    re.I | re.M,
)

SKIP = ("<TARGET", "<IP>", "YOUR_IP", "SERVER_IP", "example.com", "academy.htb")


def _clean_cmd(cmd: str) -> str:
    cmd = cmd.strip().replace("\r", "")
    cmd = re.sub(r"\s+", " ", cmd)
    return cmd[:2000]


def _ok(cmd: str) -> bool:
    if len(cmd) < 12 or len(cmd) > 2000:
        return False
    return not any(s in cmd for s in SKIP)


def extract_from_text(text: str, source: str) -> list[dict]:
    found: list[dict] = []
    seen: set[str] = set()

    def add(cmd: str, tool: str) -> None:
        cmd = _clean_cmd(cmd)
        if not _ok(cmd) or cmd in seen:
            return
        seen.add(cmd)
        found.append({"source": source, "tool": tool.lower(), "command": cmd})

    for block in CODE_BLOCK.findall(text):
        for line in block.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            m = TOOL_RE.search(line)
            if m:
                add(line, m.group(1))

    for m in INLINE_CMD.finditer(text):
        add(m.group(0), m.group(1))

    return found


def import_playbooks(vault: Path, *, max_files: int = 200) -> list[dict]:
    roots = [
        vault / "Machines",
        vault / "PENTEST_ALL",
    ]
    all_cmds: list[dict] = []
    global_seen: set[str] = set()
    count = 0

    for root in roots:
        if not root.is_dir():
            continue
        for md in root.rglob("*.md"):
            if count >= max_files:
                break
            count += 1
            try:
                text = md.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = str(md.relative_to(vault)).replace("\\", "/")
            for item in extract_from_text(text, rel):
                if item["command"] in global_seen:
                    continue
                global_seen.add(item["command"])
                all_cmds.append(item)

    return all_cmds


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--vault", default="E:/Other/PenTest/Vault")
    parser.add_argument("--max-files", type=int, default=200)
    args = parser.parse_args()
    vault = Path(args.vault).resolve()
    if not vault.is_dir():
        raise SystemExit(f"Vault not found: {vault}")

    cmds = import_playbooks(vault, max_files=args.max_files)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"commands": cmds}, ensure_ascii=False, indent=2), encoding="utf-8")
    by_tool: dict[str, int] = {}
    for c in cmds:
        by_tool[c["tool"]] = by_tool.get(c["tool"], 0) + 1
    print(f"Wrote {len(cmds)} commands to {OUT}")
    for t, n in sorted(by_tool.items()):
        print(f"  {t}: {n}")


if __name__ == "__main__":
    main()
