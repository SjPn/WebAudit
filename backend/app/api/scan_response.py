"""Build ScanResponse with computed fields."""

from app.api.schemas import ScanResponse
from app.knowledge.coverage_score import build_coverage_report
from app.scans.watchdog import is_scan_stale
from app.storage.models import Scan, Target


def scan_to_response(scan: Scan, target: Target | None = None) -> ScanResponse:
    t = target
    if t is None and getattr(scan, "target", None) is not None:
        t = scan.target
    cfg = scan.config or {}
    coverage = cfg.get("coverage")
    if not isinstance(coverage, dict) or "score" not in coverage:
        coverage = build_coverage_report(cfg, phases=scan.phases or {})
    extra: dict[str, object] = {"stale": is_scan_stale(scan), "coverage": coverage}
    if t is not None:
        extra["target_url"] = t.base_url
        extra["target_domain"] = t.domain
    return ScanResponse.model_validate(scan).model_copy(update=extra)
