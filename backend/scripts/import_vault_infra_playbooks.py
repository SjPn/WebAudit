#!/usr/bin/env python3
"""Merge Vault / machine_commands into data/knowledge/infra_playbooks.json."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "knowledge" / "infra_playbooks.json"
PLAYBOOKS = ROOT / "data" / "playbooks" / "machine_commands.json"

TOOL_MAP = {
    "nmap": "ad",
    "msf": "shell",
    "metasploit": "shell",
    "msfconsole": "shell",
    "msfvenom": "shell",
    "crackmapexec": "ad",
    "impacket": "ad",
    "bloodhound": "ad",
    "enum4linux": "ad",
    "aws": "cloud",
    "s3": "cloud",
    "az ": "cloud",
    "frida": "mobile",
    "mobsf": "mobile",
    "objection": "mobile",
}


def main() -> int:
    vault = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("E:/Other/PenTest/Vault")
    base = json.loads(OUT.read_text(encoding="utf-8")) if OUT.is_file() else {"domains": []}
    by_id = {d["id"]: d for d in base.get("domains", [])}

    if PLAYBOOKS.is_file():
        data = json.loads(PLAYBOOKS.read_text(encoding="utf-8"))
        for entry in data.get("commands", data.get("entries", [])):
            tool = (entry.get("tool") or "").lower()
            cmd = (entry.get("command") or "").strip()
            if not cmd or len(cmd) < 8:
                continue
            domain_id = None
            for key, did in TOOL_MAP.items():
                if key in tool or key in cmd.lower():
                    domain_id = did
                    break
            if not domain_id:
                continue
            dom = by_id.setdefault(
                domain_id,
                {"id": domain_id, "title": domain_id, "keywords": [], "commands": []},
            )
            cmds = dom.setdefault("commands", [])
            if cmd not in cmds and len(cmds) < 80:
                cmds.append(cmd[:500])

    if vault.is_dir():
        for md in vault.rglob("*.md"):
            if md.stat().st_size > 400_000:
                continue
            text = md.read_text(encoding="utf-8", errors="ignore")
            low = text.lower()
            for domain_id, kws in (
                ("ad", ("active directory", "kerberos", "crackmapexec", "bloodhound")),
                ("cloud", ("aws s3", "azure", "gcp", "metadata service")),
                ("mobile", ("android", "frida", "objection", "apk")),
            ):
                if not any(k in low for k in kws):
                    continue
                dom = by_id.setdefault(
                    domain_id,
                    {"id": domain_id, "title": domain_id, "keywords": [], "commands": []},
                )
                for line in text.splitlines():
                    line = line.strip()
                    if line.startswith(("nmap ", "crackmapexec ", "msfconsole ", "aws ", "frida ")):
                        cmds = dom.setdefault("commands", [])
                        if line not in cmds and len(cmds) < 100:
                            cmds.append(line[:400])

    base["domains"] = list(by_id.values())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(base, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {OUT} ({len(base['domains'])} domains)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
