"""Fuzzing baseline anomaly detection tests."""

from unittest.mock import MagicMock

from app.fuzzers.baseline import Baseline, compute_baseline, detect_anomalies


def test_reflection_detection():
    baseline = Baseline(status_code=200, content_length=100, body_hash=1, timing_ms=100, body_sample="ok")
    response = MagicMock()
    response.status_code = 200
    response.text = 'hello <script>alert(1)</script> world'

    anomalies = detect_anomalies(baseline, response, 120, "<script>alert(1)</script>")
    assert any(a["type"] in ("reflection", "xss_reflection") for a in anomalies)


def test_status_code_anomaly():
    baseline = Baseline(status_code=200, content_length=100, body_hash=1, timing_ms=100, body_sample="ok")
    response = MagicMock()
    response.status_code = 500
    response.text = "error"

    anomalies = detect_anomalies(baseline, response, 100, "test")
    assert any(a["type"] == "status_code" for a in anomalies)
