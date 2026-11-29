"""Normalize scan.status to SQLAlchemy Enum names (PENDING/STOPPED/…)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "webaudit.db"


def main() -> None:
    con = sqlite3.connect(DB)
    before = con.execute("SELECT status, COUNT(1) FROM scans GROUP BY status").fetchall()
    print("before:", before)
    con.execute(
        "UPDATE scans SET status = upper(status) "
        "WHERE status IN ('pending','running','paused','completed','stopped','error')"
    )
    con.commit()
    after = con.execute("SELECT status, COUNT(1) FROM scans GROUP BY status").fetchall()
    print("after:", after)
    con.close()


if __name__ == "__main__":
    main()
