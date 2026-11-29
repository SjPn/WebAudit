from app.scanners.exposed_content import (
    build_body_excerpt,
    find_credential_assignments,
    merge_exposed_content,
    validate_exposed_response,
)


def test_text_excerpt_truncates():
    body = "line\n" * 5000
    out = build_body_excerpt(body, max_chars=100)
    assert out["truncated"] is True
    assert len(out["excerpt"]) <= 200
    assert out["content_encoding"] == "text"


def test_binary_detected():
    body = bytes(range(256)).decode("latin-1")
    out = build_body_excerpt(body, max_chars=1000)
    assert out["content_encoding"] == "binary"
    assert "excerpt_note" in out


def test_merge_sets_preview():
    ev = merge_exposed_content({"path": "/robots.txt"}, "User-agent: *\nDisallow: /admin\n")
    assert "excerpt" in ev
    assert ev["preview"].startswith("User-agent")


def test_env_requires_real_key_value_content():
    out = validate_exposed_response(
        "/.env",
        "APP_NAME=demo\nDB_PASSWORD='real-password'\n",
        status=200,
        content_type="text/plain",
        baseline_body="<html>shell</html>",
    )
    assert out["confirmed"] is True
    assert out["confirmation"] == "dotenv-key-value"


def test_spa_catch_all_is_not_exposure():
    body = "<html><body><div id='app'>shell</div></body></html>"
    out = validate_exposed_response(
        "/.env",
        body,
        status=200,
        content_type="text/html",
        baseline_body=body,
    )
    assert out["confirmed"] is False
    assert out["spa_fallback"] is True


def test_archive_requires_magic_bytes():
    assert validate_exposed_response(
        "/backup.zip", b"PK\x03\x04data", status=200, content_type="application/zip"
    )["confirmed"]
    assert not validate_exposed_response(
        "/backup.zip", "<html>shell</html>", status=200, content_type="text/html"
    )["confirmed"]


def test_source_map_requires_valid_map_shape():
    out = validate_exposed_response(
        "/app.js.map",
        '{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}',
        status=200,
        content_type="application/json",
    )
    assert out["confirmed"] is True
    assert out["confirmation"] == "source-map-json"


def test_credential_assignment_masks_value():
    out = find_credential_assignments('const config = { password: "super-secret-value" };')
    assert out[0]["key"] == "password"
    assert "super-secret" not in out[0]["value_masked"]
