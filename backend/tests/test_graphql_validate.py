from app.scanners.graphql_validate import is_graphql_payload, parse_json_response, response_is_graphql


class FakeResp:
    def __init__(self, status: int, text: str, content_type: str = "application/json"):
        self.status_code = status
        self.text = text
        self.headers = {"content-type": content_type}


def test_is_graphql_payload():
    assert is_graphql_payload({"data": {"__typename": "Query"}})
    assert is_graphql_payload({"errors": [{"message": "x"}]})
    assert not is_graphql_payload({"html": True})


def test_response_is_graphql():
    ok = FakeResp(200, '{"data":{"__typename":"Query"}}')
    assert response_is_graphql(ok)
    bad = FakeResp(200, "<html>not graphql</html>", "text/html")
    assert not response_is_graphql(bad)


def test_parse_json_response():
    assert parse_json_response('{"a":1}', "application/json") == {"a": 1}
