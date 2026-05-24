"""Username enumeration and wordlist spray helpers."""

from app.scanners.username_enumerator import username_variants_from_display
from app.scanners.wordlists import build_credential_pairs


def test_username_variants_from_display():
    variants = username_variants_from_display("Ivan Petrov", slug="ivan-petrov")
    assert "ivan" in variants
    assert "petrov" in variants
    assert "ivan.petrov" in variants
    assert "ivan-petrov" in variants or "ivan.petrov" in variants


def test_build_credential_pairs_caps():
    users = ["admin", "guest", "root"]
    passwords = ["a", "b", "c", "d", "e"]
    pairs = build_credential_pairs(
        users, passwords, max_usernames=2, max_passwords_per_user=2, max_total=10
    )
    assert pairs == [("admin", "a"), ("admin", "b"), ("guest", "a"), ("guest", "b")]
    assert len(pairs) <= 10
