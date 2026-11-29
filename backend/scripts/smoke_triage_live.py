"""Live smoke test against running uvicorn (default :8000)."""

import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8000/api/v1"


def req(method: str, path: str, body: dict | None = None) -> tuple[int, object]:
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        BASE + path,
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, raw


def main() -> int:
    ok = True

    code, health = req("GET", "/health")
    print(f"health: {code}", health)
    ok &= code == 200

    code, target = req("POST", "/targets", {"url": "https://smoke-webaudit.example.com"})
    print(f"create target: {code}")
    if code != 201:
        print(target)
        return 1
    tid = target["id"]

    code, patched = req(
        "PATCH",
        f"/targets/{tid}",
        {"client_name": "Smoke", "environment": "staging", "roe_restrictions": "no prod"},
    )
    print(f"patch target scope: {code}", patched.get("client_name") if isinstance(patched, dict) else patched)
    ok &= code == 200

    code, scan = req("POST", "/scans", {"target_id": tid, "config": {"enable_crawl": False}})
    print(f"create scan: {code}")
    if code != 201:
        print(scan)
        return 1
    sid = scan["id"]

    # list endpoints for compare/report (empty ok)
    for path in (
        f"/scans/{sid}/attack-chains",
        f"/scans/{sid}/report-markdown",
    ):
        code, body = req("GET", path)
        print(f"GET {path}: {code}")
        ok &= code == 200

    code, findings = req("GET", f"/scans/{sid}/findings")
    print(f"findings count: {len(findings) if code == 200 and isinstance(findings, list) else 'err'}")

    if isinstance(findings, list) and findings:
        fid = findings[0]["id"]
        for fmt in ("jira", "siem", "observables"):
            r = urllib.request.Request(f"{BASE}/findings/{fid}/export?format={fmt}")
            with urllib.request.urlopen(r, timeout=15) as resp:
                print(f"export {fmt}: {resp.status}")
        code, soc = req("GET", f"/findings/{fid}/soc")
        print(f"soc bundle: {code}", soc.get("confidence", {}).get("level") if isinstance(soc, dict) else soc)
        ok &= code == 200
    else:
        print("no findings in scan — skipping finding-level exports (OK for empty scan)")

    print("SMOKE OK" if ok else "SMOKE FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
