"""Param priority + XSS reflection confirmation (DVWA-style sinks)."""

from app.fuzzers.baseline import Baseline, detect_anomalies
from app.fuzzers.param_priority import (
    should_skip_param,
    should_skip_xss_param,
    sort_param_names,
    unescaped_xss_in_body,
)
from app.fuzzers.verifier import classify_confirmation, verify_with_control_request
import pytest


def test_skip_security_and_password_params():
    assert should_skip_param("security")
    assert should_skip_param("seclev_submit")
    assert should_skip_param("password_new")
    assert should_skip_param("user_token")
    assert not should_skip_param("name")
    assert not should_skip_param("id")


def test_skip_xss_noise_params_unless_xss_url():
    assert should_skip_xss_param("token", "http://lab/search.php")
    assert should_skip_xss_param("include", "http://lab/page.php")
    assert should_skip_xss_param("redirect", "http://lab/go.php")
    assert should_skip_xss_param("phrase", "http://lab/search.php")
    assert should_skip_xss_param("send", "http://lab/form.php")
    assert should_skip_xss_param("btn", "http://lab/form.php")
    assert not should_skip_xss_param("name", "http://lab/search.php")
    assert not should_skip_xss_param("mtxMessage", "http://lab/guestbook.php")
    assert not should_skip_xss_param("default", "http://lab/vulnerabilities/xss_d/")
    # On XSS lab paths, include/redirect may still be probed
    assert not should_skip_xss_param("include", "http://lab/vulnerabilities/xss_r/")
    assert not should_skip_xss_param("redirect", "http://lab/xss_d/")


def test_sort_prefers_name_over_security():
    ordered = sort_param_names(["security", "seclev_submit", "name", "id"])
    assert ordered[0] in ("name", "id")
    assert "security" not in ordered
    assert "seclev_submit" not in ordered


def test_detect_xss_reflection_unescaped():
    payload = "<script>alert('WEBAUDITXSS')</script>"
    body = f"<html><pre>Hello {payload}</pre></html>"
    baseline = Baseline(200, 20, 1, 10.0, "<html>Hello</html>")

    class _Resp:
        status_code = 200
        text = body

    anomalies = detect_anomalies(baseline, _Resp(), 12.0, payload)
    types = {a["type"] for a in anomalies}
    assert "xss_reflection" in types
    assert classify_confirmation(anomalies, payload, baseline=baseline)


@pytest.mark.asyncio
async def test_verifier_keeps_xss_when_control_also_reflects():
    """DVWA xss_r reflects every value — control WEBAUDIT1 must not drop XSS."""
    payload = "<script>alert(1)</script>"
    test_body = f"<pre>Hello {payload}</pre>"
    baseline = Baseline(200, 30, 1, 10.0, "<pre>Hello</pre>")
    anomalies = [
        {"type": "reflection", "severity": "high", "detail": "reflected"},
    ]

    class _Http:
        transactions = [{"timing_ms": 5}]

        async def get(self, url):
            class R:
                status_code = 200
                text = "<pre>Hello WEBAUDIT1</pre>"

            return R()

        async def post(self, url, data=None):
            return await self.get(url)

    class _TestResp:
        status_code = 200
        text = test_body
        headers = {}

    filtered, confirmed = await verify_with_control_request(
        _Http(),
        method="GET",
        url="http://localhost/xss",
        param_name="name",
        all_params={"name": "x"},
        payload=payload,
        baseline=baseline,
        anomalies=anomalies,
        test_response=_TestResp(),
    )
    assert confirmed
    assert any(a["type"] == "xss_reflection" for a in filtered)


def test_unescaped_helper():
    assert unescaped_xss_in_body("<img src=x onerror=1>", "<div><img src=x onerror=1></div>")
    assert not unescaped_xss_in_body("<script>", "&lt;script&gt;")
