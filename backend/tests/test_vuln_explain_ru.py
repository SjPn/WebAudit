from app.knowledge.vuln_explain_ru import (
    category_label_ru,
    category_meaning_ru,
    severity_label_ru,
)


def test_severity_and_category_ru():
    assert severity_label_ru("critical") == "Критично"
    assert "SQL" in category_label_ru("sqli")
    assert category_meaning_ru("xss")
    assert category_meaning_ru("unknown-xyz") is None
