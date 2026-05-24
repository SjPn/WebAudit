#!/usr/bin/env python3
"""Remove markdown noise from fuzz wordlists (sqli*, lfi)."""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WL = REPO / "data" / "wordlists"

SQLI_JUNK = re.compile(
    r"^(##|####|Note how |Our `|SELECT \* FROM logins WHERE username=|"
    r"SELECT \* from products|WHERE grantee=|UNION$|Order by \d$|order by \d$)$",
    re.I,
)
SQLI_TOO_WEAK = frozenset(
    {
        "union",
        "@@version",
        "--",
        "order by 1",
        "order by 2",
        "order by 3",
        "-'-",
        "' '",
        "'&'",
        "'^'",
        "'*'",
        '"-"',
        '" "',
        '"&"',
        '"^"',
        '"*"',
    }
)


def is_sqli_payload(line: str) -> bool:
    s = line.strip()
    if len(s) < 2 or len(s) > 800:
        return False
    if s.startswith("#") and not s.startswith("#{"):
        return False
    if SQLI_JUNK.match(s):
        return False
    if s.lower() in SQLI_TOO_WEAK:
        return False
    if s.startswith("##") or "Note how we replaced" in s:
        return False
    if s.endswith("payload will be") or s.startswith("Our "):
        return False
    return any(
        x in s.lower()
        for x in (
            "'",
            '"',
            "union",
            " or ",
            " and ",
            "1=1",
            "--",
            "#",
            "sleep",
            "select",
            "order by",
            "admin",
            "information_schema",
        )
    )


def is_lfi_payload(line: str) -> bool:
    s = line.strip()
    if not s or (s.startswith("#") and "php" in s.lower() and "filter" not in s.lower()):
        return False
    if s.startswith("# PHP Filters"):
        return False
    return any(
        x in s.lower()
        for x in ("../", "..\\", "/etc/", "php://", "passwd", "win.ini", "%2e", "....")
    )


def clean_file(path: Path, validator) -> int:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    kept = [ln for ln in lines if validator(ln.strip())]
    path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
    return len(kept)


def main() -> None:
    n1 = clean_file(WL / "sqli.txt", is_sqli_payload)
    n2 = clean_file(WL / "sqli_active.txt", is_sqli_payload)
    n3 = clean_file(WL / "lfi.txt", is_lfi_payload)
    print(f"sqli.txt: {n1} lines")
    print(f"sqli_active.txt: {n2} lines")
    print(f"lfi.txt: {n3} lines")


if __name__ == "__main__":
    main()
