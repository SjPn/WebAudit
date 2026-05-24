"""Scope enforcement unit tests."""

import pytest

from app.auth.scope import ScopeEnforcer, ScopeViolationError


@pytest.fixture
def scope():
    return ScopeEnforcer(
        domain="example.com",
        base_url="https://example.com",
        scope_patterns=["/api/*", "/app/*"],
        authorized=True,
    )


def test_normalize_domain():
    assert ScopeEnforcer.normalize_domain("https://www.example.com/path") == "example.com"


def test_in_scope_path(scope):
    assert scope.is_in_scope("https://example.com/api/users")
    assert not scope.is_in_scope("https://evil.com/api/users")


def test_out_of_scope_domain():
    s = ScopeEnforcer("example.com", "https://example.com", authorized=True)
    with pytest.raises(ScopeViolationError):
        s.enforce("https://evil.com/steal")


def test_wildcard_scope():
    s = ScopeEnforcer("example.com", "https://example.com", scope_patterns=["*"], authorized=True)
    assert s.is_in_scope("https://example.com/anything")
