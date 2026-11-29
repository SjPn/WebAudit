"""Short DVWA scan focused on active+browser to verify DOM XSS detection."""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

API = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
BASE = sys.argv[2] if len(sys.argv) > 2 else "http://127.0.0.1:8088"


def req(method: str, path: str, body: dict | None = None) -> dict | list:
    data = None if body is None else json.dumps(body).encode()
    r = urllib.request.Request(
        API + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(r, timeout=120) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}


def main() -> None:
    target = req(
        "POST",
        "/api/v1/targets",
        {
            "url": BASE + "/",
            "authorization_note": "Local DVWA operator-owned lab for DOM XSS check",
            "authorized": True,
        },
    )
    tid = target["id"] if isinstance(target, dict) else None
    if not tid:
        # maybe already exists — list
        targets = req("GET", "/api/v1/targets?authorized_only=true")
        tid = next(
            (t["id"] for t in targets if BASE.replace("http://", "") in (t.get("base_url") or "")),
            None,
        )
    assert tid, "no target"
    scan = req(
        "POST",
        "/api/v1/scans",
        {
            "target_id": tid,
            "config": {
                "modules": {
                    "recon": False,
                    "waf_detect": False,
                    "crawl": True,
                    "dir_discovery": False,
                    "secrets": False,
                    "cache_audit": False,
                    "security": False,
                    "policy": False,
                    "api_checks": False,
                    "extended": False,
                    "active": True,
                    "credential_brute": False,
                    "infra": False,
                    "fuzz": False,
                    "browser": True,
                    "safe_mode": True,
                    "confirmed_only": False,
                },
                "auth": {
                    "enabled": True,
                    "username": "admin",
                    "password": "password",
                    "login_url": BASE + "/login.php",
                    "verify_url": BASE + "/index.php",
                },
                "auth_roles": [
                    {
                        "name": "dvwa-admin",
                        "username": "admin",
                        "password": "password",
                        "login_url": BASE + "/login.php",
                    }
                ],
                "threat_types": ["xss", "sqli", "lfi"],
                "crawl_seed_urls": [
                    BASE + "/vulnerabilities/xss_d/",
                    BASE + "/vulnerabilities/xss_r/",
                    BASE + "/vulnerabilities/xss_s/",
                    BASE + "/vulnerabilities/sqli/",
                ],
                "max_pages_per_scan": 20,
                "active_max_seconds": 180,
            },
        },
    )
    sid = scan["id"]
    print("scan", sid)
    for i in range(120):
        time.sleep(5)
        s = req("GET", f"/api/v1/scans/{sid}")
        print(f"[{i}] {s.get('status')} {s.get('current_phase')} {s.get('progress_percent')}")
        if s.get("status") in ("completed", "error", "stopped"):
            break
    findings = req("GET", f"/api/v1/scans/{sid}/findings")
    dom = [
        f
        for f in findings
        if "DOM" in (f.get("title") or "")
        or (f.get("evidence") or {}).get("attack_type") == "dom_xss"
    ]
    print("findings", len(findings), "dom", len(dom))
    for f in dom:
        print("DOM:", f.get("title"))
    # validate
    try:
        v = req("POST", f"/api/v1/benchmarks/local-dvwa/validate/{sid}")
        print("validate passed", v.get("passed"), v.get("summary"))
        missed = (v.get("expected") or {}).get("missed") or []
        for m in missed:
            print("missed", m.get("id"))
    except urllib.error.HTTPError as e:
        print("validate http", e.code, e.read()[:200])


if __name__ == "__main__":
    main()
