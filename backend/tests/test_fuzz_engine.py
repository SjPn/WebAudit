"""FuzzEngine unit tests."""

import pytest

from app.fuzzers.engine import FuzzEngine


class _FakeHttp:
  transactions: list = []

  async def get(self, url: str, **kwargs):
    return _Resp()

  async def post(self, url: str, **kwargs):
    return _Resp()


class _Resp:
    status_code = 200
    text = "ok"
    headers = {}


@pytest.mark.asyncio
async def test_fuzz_endpoint_returns_only_current_batch():
    engine = FuzzEngine(_FakeHttp(), safe_mode=True, verify=False)
    engine.results.append(
        type("R", (), {"url": "old"})()  # type: ignore[arg-type]
    )
    # Replace with real FuzzResult would need import - simpler: append to results list with mock
    from app.fuzzers.engine import FuzzResult

    engine.results = [
        FuzzResult(
            url="http://old/",
            method="GET",
            parameter="a",
            payload_type="xss",
            payload="x",
        )
    ]
    batch = await engine.fuzz_endpoint(
        "http://example.com/?q=test",
        "GET",
        {"q": "test"},
        payload_types=[],
    )
    assert batch == []
    assert len(engine.results) == 1
