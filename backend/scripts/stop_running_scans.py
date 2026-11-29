"""Mark RUNNING/PENDING scans as STOPPED (recovery when API event loop is starved)."""

from __future__ import annotations

import sqlite3
from pathlib import Path

DB = Path(__file__).resolve().parents[1] / "webaudit.db"


def main() -> None:
    con = sqlite3.connect(DB)
    before = con.execute(
        "SELECT id, status FROM scans WHERE status IN ('RUNNING','PENDING','running','pending')"
    ).fetchall()
    print("before:", before)
    con.execute(
        """
        UPDATE scans
        SET status = 'STOPPED',
            progress_percent = CASE WHEN progress_percent < 1 THEN 100 ELSE progress_percent END,
            current_phase = 'stopped',
            completed_at = COALESCE(completed_at, CURRENT_TIMESTAMP)
        WHERE status IN ('RUNNING','PENDING','running','pending')
        """
    )
    con.commit()
    after = con.execute(
        "SELECT status, COUNT(1) FROM scans GROUP BY status"
    ).fetchall()
    print("after:", after)
    con.close()


if __name__ == "__main__":
    main()
