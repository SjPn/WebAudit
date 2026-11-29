"""Fuzz result verification to reduce false positives."""

from app.fuzzers.baseline import Baseline
from app.fuzzers.fuzz_targets import looks_like_static_body
from app.fuzzers.param_priority import looks_like_xss_payload, unescaped_xss_in_body
from app.scanners.waf_detect import is_waf_or_block_response


STRONG_TYPES = frozenset({"reflection", "xss_reflection", "sql_error", "timing_anomaly"})


def classify_confirmation(anomalies: list[dict], payload: str, *, baseline: Baseline | None = None) -> bool:
    if not anomalies:
        return False
    types = {a.get("type") for a in anomalies}
    # sql_error alone on WAF block pages is a common false positive
    if types == {"sql_error"}:
        return False
    if "xss_reflection" in types:
        return True
    if types == {"reflection"} and baseline and looks_like_static_body(baseline.body_sample):
        # Reflection-only on static JS/CSS is noise (e.g. ".version" in jQuery).
        return False
    if types == {"reflection"} and looks_like_xss_payload(payload):
        return True
    if "reflection" in types or "sql_error" in types:
        return True
    if "timing_anomaly" in types and any(x in payload.lower() for x in ("sleep", "waitfor", "benchmark")):
        return True
    # A single generic anomaly is often noise; a combination is more meaningful.
    if types == {"status_code"} or types == {"length_anomaly"}:
        return False
    if len(types) >= 2:
        return True
    return False


async def verify_with_control_request(
    http,
    *,
    method: str,
    url: str,
    param_name: str,
    all_params: dict,
    payload: str,
    baseline: Baseline,
    anomalies: list[dict],
    test_response=None,
) -> tuple[list[dict], bool]:
    """Re-test with benign value; drop anomalies that also trigger on harmless input."""
    test_body = (test_response.text or "") if test_response is not None else ""
    if test_response is not None:
        blocked, waf_name = is_waf_or_block_response(
            test_response.status_code,
            test_response.text or "",
            dict(test_response.headers),
        )
        if blocked:
            return [], False

    if not classify_confirmation(anomalies, payload, baseline=baseline):
        return anomalies, False

    control_params = dict(all_params)
    control_params[param_name] = "WEBAUDIT1"
    try:
        if method.upper() == "GET":
            from app.fuzzers.engine import FuzzEngine

            test_url = FuzzEngine._build_url(url, control_params)
            resp = await http.get(test_url)
        else:
            resp = await http.post(url, data=control_params)
        control_body = resp.text or ""
        tx = http.transactions[-1]
        timing = tx.get("timing_ms", 0)
    except Exception:
        return anomalies, classify_confirmation(anomalies, payload, baseline=baseline)

    filtered: list[dict] = []
    for a in anomalies:
        atype = a.get("type")
        # Reflective sinks echo *all* input (DVWA xss_r). Control echo is expected —
        # keep XSS-shaped unescaped reflections instead of dropping them.
        if atype in ("reflection", "xss_reflection"):
            if looks_like_xss_payload(payload) and unescaped_xss_in_body(payload, test_body or payload):
                filtered.append({**a, "type": "xss_reflection"})
                continue
            if "WEBAUDIT1" in control_body:
                continue
        if atype == "status_code" and resp.status_code != baseline.status_code:
            if abs(len(control_body) - baseline.content_length) < 50:
                continue
        if atype == "length_anomaly":
            if abs(len(control_body) - baseline.content_length) > baseline.content_length * 0.2:
                continue
        if atype == "timing_anomaly":
            if timing > baseline.timing_ms * 3 + 2000:
                continue
        filtered.append(a)

    confirmed = classify_confirmation(filtered, payload, baseline=baseline) and len(filtered) > 0
    return filtered, confirmed
