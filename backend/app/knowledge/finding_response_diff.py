"""Baseline vs payload response comparison for manual follow-up."""

from __future__ import annotations

from typing import Any


def response_diff_from_evidence(ev: dict[str, Any]) -> dict[str, Any] | None:
  if not isinstance(ev, dict):
    return None
  if isinstance(ev.get("baseline_diff"), dict):
    return ev["baseline_diff"]

  baseline = ev.get("baseline") if isinstance(ev.get("baseline"), dict) else {}
  payload_resp = {}
  if ev.get("status") is not None:
    payload_resp["status"] = ev.get("status")
  if ev.get("timing_ms") is not None:
    payload_resp["timing_ms"] = ev.get("timing_ms")
  preview = ev.get("response_preview") or ev.get("excerpt")
  if preview:
    payload_resp["preview"] = str(preview)[:400]
  if ev.get("content_length") is not None:
    payload_resp["content_length"] = ev.get("content_length")

  if not payload_resp and not baseline:
    return None

  delta: dict[str, Any] = {}
  if baseline.get("timing_ms") is not None and payload_resp.get("timing_ms") is not None:
    delta["timing_ms"] = round(float(payload_resp["timing_ms"]) - float(baseline["timing_ms"]), 1)
  if baseline.get("content_length") is not None and payload_resp.get("content_length") is not None:
    delta["content_length"] = int(payload_resp["content_length"]) - int(baseline["content_length"])
  if baseline.get("status") is not None and payload_resp.get("status") is not None:
    delta["status_changed"] = baseline["status"] != payload_resp["status"]

  return {
    "baseline": baseline,
    "payload_response": payload_resp,
    "delta": delta,
  }
