"""OpenAPI / GraphQL seed helpers."""

from app.scanners.openapi_seeds import extract_openapi_endpoints


def test_extract_openapi_path_params():
    spec = {
        "paths": {
            "/api/users/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path"},
                        {"name": "verbose", "in": "query"},
                    ]
                }
            }
        }
    }
    seeds = extract_openapi_endpoints(spec, "http://example.com/")
    assert len(seeds) == 1
    assert seeds[0]["method"] == "GET"
    assert "/api/users/1" in seeds[0]["url"]
    assert "verbose" in seeds[0]["parameters"]


def test_race_playbooks_named():
    from app.scanners.business_logic import RACE_PLAYBOOKS, _race_playbook_for_url

    assert len(RACE_PLAYBOOKS) >= 3
    assert _race_playbook_for_url("https://x/coupon/redeem") == "coupon_redeem"
    assert _race_playbook_for_url("https://x/static/css") is None
