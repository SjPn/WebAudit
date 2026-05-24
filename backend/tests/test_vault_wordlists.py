"""Vault-imported wordlists are loaded and preferred over builtins."""

from pathlib import Path

from app.payloads.catalog import PayloadCatalog, PayloadType
from app.payloads.wordlist_loader import (
    load_active_sqli_probes,
    load_admin_paths,
    load_common_dirs,
    load_sensitive_paths,
    wordlists_root,
)


def test_wordlists_dir_has_vault_files():
    root = wordlists_root()
    assert (root / "sqli.txt").is_file()
    assert (root / "xss.txt").is_file()
    assert (root / "sensitive_paths.txt").is_file()


def test_sqli_prefers_core_then_full_wordlist():
    payloads = PayloadCatalog.get_payloads(PayloadType.SQLI, safe_mode=True, limit=160)
    assert len(payloads) >= 10
    assert payloads[0].description == "wordlist:sqli_core.txt"
    assert any("admin' or" in p.value.lower() for p in payloads)


def test_fuzz_limit_is_160():
    from app.payloads.wordlist_loader import fuzz_limit_for_type

    assert fuzz_limit_for_type(PayloadType.SQLI) == 160


def test_active_sqli_from_file():
    probes = load_active_sqli_probes(safe_mode=True, limit=40)
    assert len(probes) >= 5
    assert probes[0][1].startswith("wordlist:")


def test_path_lists_from_files():
    assert len(load_sensitive_paths()) >= 30
    assert len(load_admin_paths()) >= 10
    assert len(load_common_dirs()) >= 50


def test_import_script_exists():
    script = Path(__file__).resolve().parents[1] / "scripts" / "import_vault_wordlists.py"
    assert script.is_file()
