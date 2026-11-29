"""Tests for fuzz target selection and static-asset FP guards."""

from app.fuzzers.baseline import Baseline, detect_anomalies
from app.fuzzers.fuzz_targets import (
    allow_synthetic_probe_params,
    is_reflection_noise,
    is_static_asset_url,
    select_fuzz_endpoints,
)
from app.fuzzers.injection_targets import expand_injection_targets
from app.fuzzers.verifier import classify_confirmation


class _Ep:
    def __init__(self, url: str, **kwargs):
        self.url = url
        self.method = kwargs.get("method", "GET")
        self.parameters = kwargs.get("parameters", {})
        self.forms = kwargs.get("forms", [])
        self.tags = kwargs.get("tags", [])


def test_static_asset_url():
    assert is_static_asset_url("http://x.com/js/jquery-1.8.2.min.js")
    assert not is_static_asset_url("http://x.com/login.php")


def test_reflection_noise_on_jquery_body():
    sample = "/*! jQuery v1.8.2 */ function(a,b){ .version"
    assert is_reflection_noise(sample, ".version", 0)


def test_detect_anomalies_skips_static_reflection():
    baseline = Baseline(
        status_code=200,
        content_length=1000,
        body_hash=1,
        timing_ms=100,
        body_sample="/*! jQuery */ function(a,b){ .version",
    )
    class _Resp:
        status_code = 200
        text = baseline.body_sample

    anomalies = detect_anomalies(baseline, _Resp(), 100, ".version")
    assert not any(a["type"] == "reflection" for a in anomalies)


def test_classify_confirmation_rejects_reflection_only_on_static():
    baseline = Baseline(200, 500, 1, 50.0, "function(){ .version")
    assert not classify_confirmation(
        [{"type": "reflection", "severity": "high"}],
        ".version",
        baseline=baseline,
    )


def test_select_fuzz_endpoints_prioritizes_login():
    eps = [
        _Ep("http://x.com/static/app.min.js"),
        _Ep("http://x.com/login.jsp", forms=[{"inputs": [{"name": "uid"}]}]),
        _Ep("http://x.com/index.html"),
    ]
    picked = select_fuzz_endpoints(eps, max_count=2)
    assert all(not is_static_asset_url(e.url) for e in picked)
    assert picked[0].url.endswith("login.jsp")


def test_expand_injection_targets_from_forms():
    eps = [
        _Ep(
            "http://bank.example/login",
            forms=[
                {
                    "method": "POST",
                    "action": "/bank/login.aspx",
                    "inputs": [{"name": "username"}, {"name": "password"}],
                }
            ],
        )
    ]
    targets = expand_injection_targets(eps)
    assert len(targets) == 1
    assert targets[0].method == "POST"
    assert "username" in targets[0].parameters


def test_allow_synthetic_only_on_dynamic_urls():
    assert allow_synthetic_probe_params("http://x.com/search.php", False)
    assert not allow_synthetic_probe_params("http://x.com/about", False)
    assert allow_synthetic_probe_params("http://x.com/about.html", False)
    assert allow_synthetic_probe_params("http://x.com/about.html", True)
