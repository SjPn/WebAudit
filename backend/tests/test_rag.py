"""RAG index and checklist helpers."""

import json
from pathlib import Path

import pytest

from app.knowledge.finding_checklist import checklist_for_finding
from app.knowledge.phase_playbooks import get_phase_playbook
from app.knowledge.rag import search


@pytest.fixture
def mini_index(tmp_path, monkeypatch):
    index = {
        "chunk_count": 2,
        "chunks": [
            {
                "source": "cybersecurity_cheatsheets/SQLi.md",
                "text": "SQL injection uses unsanitized input in queries. Test with quote and UNION.",
            },
            {
                "source": "METHODOLOGY/Checklist.md",
                "text": "Check IDOR on profile endpoints and file upload restrictions.",
            },
        ],
    }
    path = tmp_path / "rag_index.json"
    path.write_text(json.dumps(index), encoding="utf-8")
    monkeypatch.setenv("RAG_INDEX_PATH", str(path))
    from app.config import get_settings

    get_settings.cache_clear()
    from app.knowledge import rag as rag_mod

    rag_mod._load_index.cache_clear()
    yield path
    get_settings.cache_clear()
    rag_mod._load_index.cache_clear()


def test_search_sqli(mini_index):
    hits = search("SQL injection error union", top_k=2)
    assert hits
    assert "SQL" in hits[0]["text"] or "sql" in hits[0]["source"].lower()


def test_phase_playbook_fuzz():
    pb = get_phase_playbook("fuzz")
    assert pb is not None
    assert "goal" in pb
    assert pb.get("techniques")


def test_finding_checklist_idor():
    out = checklist_for_finding(
        {"title": "IDOR on user profile", "category": "idor", "description": "access other user"}
    )
    assert out["items"]
    assert any("user id" in it.lower() or "account" in it.lower() for it in out["items"])
