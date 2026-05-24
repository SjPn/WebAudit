"""Multi-vector input fuzzing engine."""

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from app.config import get_settings
from app.fuzzers.baseline import compute_baseline, detect_anomalies
from app.fuzzers.verifier import classify_confirmation, verify_with_control_request
from app.logging_config import get_logger
from app.payloads.catalog import PayloadCatalog, PayloadType
from app.scanners.http_client import ScopedHttpClient

logger = get_logger(__name__)
settings = get_settings()


@dataclass
class FuzzResult:
    url: str
    method: str
    parameter: str
    payload_type: str
    payload: str
    anomalies: list[dict] = field(default_factory=list)
    severity: str = "info"
    evidence: dict = field(default_factory=dict)
    confirmed: bool = False


FuzzProgressCallback = Callable[[dict[str, Any]], Awaitable[None]]


class FuzzEngine:
    def __init__(
        self,
        http: ScopedHttpClient,
        safe_mode: bool = True,
        max_payloads: int | None = None,
        stop_check=None,
        *,
        verify: bool = True,
        confirmed_only: bool = False,
        on_progress: FuzzProgressCallback | None = None,
    ) -> None:
        self.http = http
        self.safe_mode = safe_mode
        self.max_payloads = max_payloads or settings.max_fuzz_payloads_per_param
        self.stop_check = stop_check or (lambda: False)
        self.verify = verify
        self.confirmed_only = confirmed_only
        self.on_progress = on_progress
        self.results: list[FuzzResult] = []

    async def fuzz_endpoint(
        self,
        url: str,
        method: str = "GET",
        parameters: dict[str, Any] | None = None,
        forms: list[dict] | None = None,
        payload_types: list[PayloadType] | None = None,
    ) -> list[FuzzResult]:
        types = payload_types or PayloadCatalog.all_types(self.safe_mode)
        params = parameters or {}

        if not params and forms:
            for form in forms:
                for inp in form.get("inputs", []):
                    if inp.get("name"):
                        params[inp["name"]] = inp.get("value") or "test"

        if not params:
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            params = {k: v[0] for k, v in qs.items()}
            if not params:
                params = {"q": "test", "id": "1", "search": "test"}

        start_len = len(self.results)
        param_names = list(params.keys())
        param_total = len(param_names)
        for param_index, param_name in enumerate(param_names, start=1):
            if self.stop_check():
                break
            await self._fuzz_parameter(url, method, param_name, params, types)
            if self.on_progress:
                await self.on_progress(
                    {
                        "url": url,
                        "method": method,
                        "parameter": param_name,
                        "param_index": param_index,
                        "param_total": param_total,
                    }
                )

        return self.results[start_len:]

    async def _fuzz_parameter(
        self,
        url: str,
        method: str,
        param_name: str,
        all_params: dict[str, Any],
        payload_types: list[PayloadType],
    ) -> None:
        baseline_params = dict(all_params)
        try:
            if method.upper() == "GET":
                baseline_resp = await self.http.get(
                    self._build_url(url, baseline_params)
                )
            else:
                baseline_resp = await self.http.post(url, data=baseline_params)
            baseline_tx = self.http.transactions[-1]
            baseline = compute_baseline(baseline_resp, baseline_tx.get("timing_ms", 0))
        except Exception as e:
            logger.debug("baseline_failed", error=str(e))
            return

        for ptype in payload_types:
            if self.stop_check():
                break
            from app.payloads.wordlist_loader import fuzz_limit_for_type

            limit = min(self.max_payloads, fuzz_limit_for_type(ptype))
            payloads = PayloadCatalog.get_payloads(ptype, self.safe_mode, limit)
            if self.on_progress:
                await self.on_progress(
                    {
                        "url": url,
                        "method": method,
                        "parameter": param_name,
                        "threat_type": ptype.value,
                        "payloads_planned": len(payloads),
                        "param_index": 0,
                        "param_total": 0,
                    }
                )
            if not payloads:
                continue
            for payload in payloads:
                if self.stop_check():
                    break
                test_params = dict(all_params)
                test_params[param_name] = payload.value
                try:
                    if method.upper() == "GET":
                        resp = await self.http.get(self._build_url(url, test_params))
                    else:
                        resp = await self.http.post(url, data=test_params)

                    tx = self.http.transactions[-1]
                    timing = tx.get("timing_ms", 0)
                    anomalies = detect_anomalies(baseline, resp, timing, payload.value)
                    if not anomalies:
                        continue

                    confirmed = classify_confirmation(anomalies, payload.value)
                    if self.verify:
                        anomalies, confirmed = await verify_with_control_request(
                            self.http,
                            method=method,
                            url=url,
                            param_name=param_name,
                            all_params=all_params,
                            payload=payload.value,
                            baseline=baseline,
                            anomalies=anomalies,
                            test_response=resp,
                        )
                    if not anomalies:
                        continue
                    if self.confirmed_only and not confirmed:
                        continue

                    max_sev = max(
                        anomalies,
                        key=lambda a: {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}.get(
                            a.get("severity", "info"), 0
                        ),
                    )
                    result = FuzzResult(
                        url=url,
                        method=method,
                        parameter=param_name,
                        payload_type=ptype.value,
                        payload=payload.value,
                        anomalies=anomalies,
                        severity=max_sev.get("severity", "medium"),
                        confirmed=confirmed,
                        evidence={
                            "status": resp.status_code,
                            "timing_ms": timing,
                            "response_preview": resp.text[:300],
                            "confirmed": confirmed,
                        },
                    )
                    self.results.append(result)
                except Exception as e:
                    logger.debug("fuzz_error", param=param_name, error=str(e))

    async def fuzz_json(self, url: str, base_body: dict[str, Any]) -> list[FuzzResult]:
        for key in base_body:
            if self.stop_check():
                break
            for ptype in PayloadCatalog.all_types(self.safe_mode)[:3]:
                for payload in PayloadCatalog.get_payloads(ptype, self.safe_mode, 3):
                    body = dict(base_body)
                    body[key] = payload.value
                    try:
                        resp = await self.http.post(url, json=body)
                        if payload.value in (resp.text or ""):
                            self.results.append(
                                FuzzResult(
                                    url=url,
                                    method="POST",
                                    parameter=key,
                                    payload_type=ptype.value,
                                    payload=payload.value,
                                    anomalies=[{"type": "reflection", "severity": "high"}],
                                    severity="high",
                                )
                            )
                    except Exception:
                        pass
        return self.results

    @staticmethod
    def _build_url(url: str, params: dict[str, Any]) -> str:
        parsed = urlparse(url)
        query = urlencode({k: str(v) for k, v in params.items()})
        return urlunparse(parsed._replace(query=query))
