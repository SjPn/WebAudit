"""Re-export (implementation in `app.scanners.activity_detail`)."""

from app.scanners.activity_detail import (
    activity_detail,
    activity_from_finding,
    merge_detail,
)

__all__ = ["activity_detail", "activity_from_finding", "merge_detail"]
