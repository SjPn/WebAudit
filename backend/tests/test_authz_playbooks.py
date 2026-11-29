"""AuthZ playbook ID extraction and URL swap."""

from app.scanners.authz_playbooks import (
    PLAYBOOK_PATHS,
    _extract_ids,
    _playbook_urls,
    _swap_id_in_url,
)


def test_extract_ids_from_path_and_json():
    url = "https://ex.com/api/users/42?order_id=7"
    body = '{"user_id": 99, "name": "a", "order_id": "11111111-1111-1111-1111-111111111111"}'
    ids = _extract_ids(url, body)
    assert "42" in ids
    assert "7" in ids
    assert "99" in ids
    assert "11111111-1111-1111-1111-111111111111" in ids


def test_swap_id_in_url():
    assert _swap_id_in_url("https://ex.com/api/users/10", "10", "11") == "https://ex.com/api/users/11"
    assert _swap_id_in_url("https://ex.com/x", "10", "11") is None


def test_playbook_urls_contain_id():
    urls = _playbook_urls("https://ex.com", "55")
    assert any("/api/users/55" in u for u in urls)
    assert len(urls) == len(PLAYBOOK_PATHS)
