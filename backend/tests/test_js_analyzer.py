from app.scanners.js_analyzer import JavaScriptAnalyzer


def test_js_analyzer_finds_secret_like_assignment_and_source_map():
    analyzer = JavaScriptAnalyzer(None, "https://example.test")
    result = analyzer._analyze_content(
        'const cfg = { password: "not-a-placeholder-value" }; //# sourceMappingURL=app.js.map',
        "https://example.test/app.js",
    )
    assert result.hidden_secrets[0]["key"] == "password"
    assert result.source_maps == ["https://example.test/app.js.map"]
