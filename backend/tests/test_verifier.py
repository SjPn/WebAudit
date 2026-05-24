"""Fuzz verification helpers."""

from app.fuzzers.verifier import classify_confirmation


def test_classify_reflection_confirmed():
    anomalies = [{"type": "reflection", "severity": "high"}]
    assert classify_confirmation(anomalies, "<script>") is True


def test_classify_status_only_not_confirmed():
    anomalies = [{"type": "status_code", "severity": "medium"}]
    assert classify_confirmation(anomalies, "../../../etc/passwd") is False


def test_classify_dual_anomaly_confirmed():
    anomalies = [
        {"type": "status_code", "severity": "medium"},
        {"type": "length_anomaly", "severity": "medium"},
    ]
    assert classify_confirmation(anomalies, "test") is True
