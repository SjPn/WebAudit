"""PoC markdown and Burp/raw HTTP export for findings."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse


def format_burp_request(tx: Any) -> str:
  """Raw HTTP request suitable for Burp Repeater paste."""
  method = (getattr(tx, "request_method", None) or "GET").upper()
  url = getattr(tx, "request_url", "") or ""
  headers = getattr(tx, "request_headers", None) or {}
  body = getattr(tx, "request_body", None) or ""

  parsed = urlparse(url)
  path = parsed.path or "/"
  if parsed.query:
    path = f"{path}?{parsed.query}"

  lines = [f"{method} {path} HTTP/1.1", f"Host: {parsed.netloc}"]
  for k, v in headers.items():
    if k.lower() not in ("host", "content-length"):
      lines.append(f"{k}: {v}")
  if body and method in ("POST", "PUT", "PATCH"):
    if "Content-Type" not in {h.split(":")[0] for h in lines[2:]}:
      lines.append("Content-Type: application/x-www-form-urlencoded")
    lines.append(f"Content-Length: {len(body.encode('utf-8', errors='replace'))}")
    lines.append("")
    lines.append(body)
  else:
    lines.append("")
  return "\r\n".join(lines)


def build_poc_markdown(
  finding: dict[str, Any],
  *,
  concrete_steps: list[dict[str, Any]] | None = None,
  response_diff: dict[str, Any] | None = None,
  confidence: dict[str, str] | None = None,
) -> str:
  ev = finding.get("evidence") or {}
  title = finding.get("title") or "Finding"
  category = finding.get("category") or ""
  severity = finding.get("severity") or ""
  lines = [
    f"# PoC: {title}",
    "",
    f"- **Severity:** {severity}",
    f"- **Category:** {category}",
  ]
  if confidence:
    lines.append(f"- **Confidence:** {confidence.get('level')} — {confidence.get('reason', '')}")
  lines.append("")

  if response_diff:
    b = response_diff.get("baseline") or {}
    p = response_diff.get("payload_response") or {}
    d = response_diff.get("delta") or {}
    lines.extend(
      [
        "## Response diff",
        "",
        "| | Baseline | Payload |",
        "|---|---|---|",
        f"| HTTP | {b.get('status', '—')} | {p.get('status', '—')} |",
        f"| Time (ms) | {b.get('timing_ms', '—')} | {p.get('timing_ms', '—')} |",
        f"| Size (bytes) | {b.get('content_length', '—')} | {p.get('content_length', '—')} |",
      ]
    )
    if d:
      lines.append(f"| Delta | | timing {d.get('timing_ms', '—')} ms, size {d.get('content_length', '—')} |")
    lines.append("")

  repro = finding.get("reproduction_steps") or []
  if repro:
    lines.extend(["## Reproduction", ""])
    for i, step in enumerate(repro, 1):
      lines.append(f"{i}. {step}")
    lines.append("")

  if concrete_steps:
    lines.extend(["## Manual verification steps", ""])
    for i, step in enumerate(concrete_steps, 1):
      lines.append(f"### {i}. {step.get('title', 'Step')}")
      if step.get("why"):
        lines.append(f"**Why:** {step['why']}")
      lines.append(f"**Where:** {step.get('inject_where', '')}")
      if step.get("payload"):
        lines.append(f"**Payload:** `{step['payload']}`")
      lines.append(f"**Expect:** {step.get('expect', '')}")
      if step.get("command"):
        lines.append("")
        lines.append("```bash")
        lines.append(str(step["command"]))
        lines.append("```")
      lines.append("")

  url = ev.get("request_url") or ev.get("url")
  if url:
    lines.extend([f"**Target URL:** {url}", ""])

  return "\n".join(lines).strip()
