"""Finding guidance knowledge base."""

from app.knowledge.finding_guidance import (
    attach_guidance_to_evidence,
    guidance_for_category,
    module_guide_for_config,
)


def test_guidance_xss():
    g = guidance_for_category("xss", "Reflected XSS in q")
    assert g is not None
    assert g.get("impact_ru")
    assert len(g.get("remediation_steps") or []) >= 2


def test_attach_guidance():
    ev = attach_guidance_to_evidence("sqli", {}, title="SQL error")
    assert "guidance" in ev
    assert ev["guidance"].get("references")


def test_guidance_clickjacking():
    g = guidance_for_category("clickjacking", "Clickjacking protection missing")
    assert g is not None
    assert "clickjacking" in g.get("title_ru", "").lower() or "Clickjacking" in g.get("title_ru", "")


def test_guidance_admin_panel():
    g = guidance_for_category("admin-panel", "Admin panel candidate")
    assert g is not None
    assert "админ" in g.get("impact_ru", "").lower()
    mods = module_guide_for_config(
        {"enable_recon": True, "enable_fuzz": True, "enable_credential_brute": False}
    )
    ids = {m["module_id"] for m in mods}
    assert "recon" in ids
    assert "fuzz" in ids
    assert "credential_brute" not in ids
