"""Expand crawl endpoints into injection test targets (forms + query params)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urljoin, urlparse

from app.fuzzers.fuzz_targets import is_static_asset_url


@dataclass
class InjectionTarget:
    url: str
    method: str = "GET"
    parameters: dict[str, Any] = field(default_factory=dict)


def _params_from_url(url: str) -> dict[str, str]:
    qs = parse_qs(urlparse(url).query)
    return {k: v[0] for k, v in qs.items() if v}


def expand_injection_targets(endpoints: list[Any]) -> list[InjectionTarget]:
    targets: list[InjectionTarget] = []
    seen: set[tuple[str, str, tuple[str, ...]]] = set()

    def add(url: str, method: str, parameters: dict[str, Any]) -> None:
        if is_static_asset_url(url):
            return
        params = {k: str(v) for k, v in parameters.items() if k}
        if not params:
            return
        key = (url, method.upper(), tuple(sorted(params.keys())))
        if key in seen:
            return
        seen.add(key)
        targets.append(InjectionTarget(url=url, method=method.upper(), parameters=params))

    for ep in endpoints:
        url = str(getattr(ep, "url", "") or "")
        method = str(getattr(ep, "method", "GET") or "GET")
        params = dict(getattr(ep, "parameters", None) or {})
        url_params = _params_from_url(url)
        if url_params:
            merged = dict(url_params)
            merged.update(params)
            add(url, method, merged)
        elif params:
            add(url, method, params)

        forms = getattr(ep, "forms", None) or []
        for form in forms:
            action = str(form.get("action") or url)
            if not action.startswith("http"):
                action = urljoin(url, action)
            form_method = str(form.get("method") or method or "GET").upper()
            inputs = form.get("inputs") or []
            form_params = {
                str(i.get("name")): str(i.get("value") or "test")
                for i in inputs
                if i.get("name")
            }
            add(action, form_method, form_params)

    return targets
