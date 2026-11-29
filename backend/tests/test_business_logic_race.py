"""Race / TOCTOU response-diff heuristics."""

from app.scanners.business_logic import RACE_PATH_HINTS, _race_finding


def test_race_hints_cover_common_flows():
    for h in ("coupon", "checkout", "transfer", "claim", "vote"):
        assert h in RACE_PATH_HINTS


def test_race_finding_many_successes():
    rows = [(200, "aaa", "ok")] * 6
    f = _race_finding("https://ex.com/redeem", rows, method="POST")
    assert f is not None
    assert f.category == "race-condition"
    assert f.evidence["success_count"] == 6


def test_race_finding_divergent_bodies():
    rows = [
        (200, "hash1", "a"),
        (200, "hash2", "b"),
        (200, "hash3", "c"),
        (500, "", ""),
    ]
    f = _race_finding("https://ex.com/checkout", rows, method="POST")
    assert f is not None
    assert f.evidence["unique_body_hashes"] == 3


def test_race_finding_too_few_ok():
    rows = [(200, "a", "x"), (403, "b", "y"), (0, "", "")]
    assert _race_finding("https://ex.com/vote", rows, method="GET") is None
