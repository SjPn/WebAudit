"""Baseline response capture for anomaly detection."""

from dataclasses import dataclass

import httpx


@dataclass
class Baseline:
    status_code: int
    content_length: int
    body_hash: int
    timing_ms: float
    body_sample: str


def compute_baseline(response: httpx.Response, timing_ms: float) -> Baseline:
    body = response.text or ""
    return Baseline(
        status_code=response.status_code,
        content_length=len(body),
        body_hash=hash(body[:5000]),
        timing_ms=timing_ms,
        body_sample=body[:500],
    )


def detect_anomalies(
    baseline: Baseline,
    response: httpx.Response,
    timing_ms: float,
    payload: str,
) -> list[dict]:
    anomalies: list[dict] = []
    body = response.text or ""

    if payload in body:
        anomalies.append({
            "type": "reflection",
            "severity": "high",
            "detail": "Payload reflected in response body",
        })

    if response.status_code != baseline.status_code:
        anomalies.append({
            "type": "status_code",
            "severity": "medium",
            "detail": f"Status changed {baseline.status_code} -> {response.status_code}",
        })

    len_diff = abs(len(body) - baseline.content_length)
    if len_diff > baseline.content_length * 0.2 and len_diff > 100:
        anomalies.append({
            "type": "length_anomaly",
            "severity": "medium",
            "detail": f"Response length delta: {len_diff} bytes",
        })

    if timing_ms > baseline.timing_ms * 3 + 2000:
        anomalies.append({
            "type": "timing_anomaly",
            "severity": "high",
            "detail": f"Response time {timing_ms:.0f}ms vs baseline {baseline.timing_ms:.0f}ms",
        })

    sql_errors = ["sql syntax", "mysql", "postgresql", "sqlite", "ora-", "odbc"]
    if any(err in body.lower() for err in sql_errors):
        anomalies.append({
            "type": "sql_error",
            "severity": "high",
            "detail": "SQL error message in response",
        })

    return anomalies
