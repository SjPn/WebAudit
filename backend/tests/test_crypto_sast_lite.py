"""Crypto / password SAST-lite pattern tests."""

from app.scanners.crypto_sast_lite import scan_text_for_crypto_smells


def test_md5_password_smell():
    code = "def store(p):\n    return md5(password)\n"
    findings = scan_text_for_crypto_smells(code, source_url="http://x/app.py")
    assert any(f.evidence.get("smell_id") == "md5_password" for f in findings)


def test_diy_xor_smell():
    code = "// homemade crypto\nfunction xor_encrypt(data, key) { return data; }"
    findings = scan_text_for_crypto_smells(code, source_url="http://x/a.js")
    assert any(f.evidence.get("smell_id") == "diy_xor_cipher" for f in findings)


def test_math_random_token():
    code = "const token = Math.random().toString(36); // session token"
    findings = scan_text_for_crypto_smells(code, source_url="http://x/a.js")
    assert any(f.evidence.get("smell_id") == "math_random_token" for f in findings)


def test_clean_bcrypt_no_md5_hit():
    code = "password_hash($password, PASSWORD_BCRYPT);"
    findings = scan_text_for_crypto_smells(code, source_url="http://x/a.php")
    assert not any(f.evidence.get("smell_id") == "md5_password" for f in findings)
