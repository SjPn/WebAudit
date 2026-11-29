"""Tests for scan watchdog."""

from datetime import datetime, timedelta, timezone

from app.scans.watchdog import is_scan_stale
from app.storage.models import Scan, ScanStatus


def test_is_scan_stale_running_old():
    scan = Scan(
        target_id="t1",
        status=ScanStatus.RUNNING,
        started_at=datetime.now(timezone.utc) - timedelta(hours=10),
        current_phase="fuzz",
    )
    assert is_scan_stale(scan, hours=6) is True


def test_is_scan_stale_completed_false():
    scan = Scan(
        target_id="t1",
        status=ScanStatus.COMPLETED,
        started_at=datetime.now(timezone.utc) - timedelta(hours=10),
    )
    assert is_scan_stale(scan) is False


def test_pending_without_started_at_not_immediately_stale():
    """Brand-new PENDING with no started_at must not be killed instantly."""
    scan = Scan(
        target_id="t1",
        status=ScanStatus.PENDING,
        started_at=None,
    )
    assert is_scan_stale(scan, hours=6) is False
