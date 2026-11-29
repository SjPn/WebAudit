"""Tests for PDF fonts and activity log filtering."""

from datetime import datetime, timezone

from app.reports.pdf_activity import _is_routine_noise
from app.reports.pdf_fonts import register_pdf_fonts


class _FakeEvent:
    def __init__(self, message: str, detail: dict, created_at=None):
        self.message = message
        self.detail = detail
        self.event_type = detail.get("module", "test")
        self.created_at = created_at


def test_register_pdf_fonts_unicode():
    regular, bold, mono = register_pdf_fonts()
    assert regular
    assert bold
    assert mono


def test_routine_noise_dir_probe_404():
    ev = _FakeEvent(
        "Probe sensitive path /robots.txt — not publicly readable (HTTP 404)",
        {
            "module": "dir_discovery",
            "result_role": "probe",
            "verdict": "secure",
        },
    )
    assert _is_routine_noise(ev)


def test_routine_noise_fuzz_progress():
    ev = _FakeEvent(
        "Fuzz parameter id",
        {
            "module": "fuzz",
            "result_role": "progress",
            "verdict": "info",
        },
    )
    assert _is_routine_noise(ev)


def test_not_noise_vulnerable():
    ev = _FakeEvent(
        "SQL injection anomaly",
        {
            "module": "fuzz",
            "result_role": "finding",
            "verdict": "vulnerable",
        },
    )
    assert not _is_routine_noise(ev)


def test_not_noise_summary():
    ev = _FakeEvent(
        "Dir discovery complete",
        {
            "module": "dir_discovery",
            "result_role": "summary",
            "verdict": "info",
        },
        created_at=datetime.now(timezone.utc),
    )
    assert not _is_routine_noise(ev)
