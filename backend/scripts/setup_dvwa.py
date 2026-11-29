"""Create/reset DVWA DB and verify admin login (local lab)."""

from __future__ import annotations

import re
import sys

import httpx

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8088"


def main() -> None:
    with httpx.Client(base_url=BASE, follow_redirects=True, timeout=30.0) as c:
        r = c.get("/setup.php")
        tok = re.search(r"user_token' value='([a-f0-9]+)'", r.text)
        if not tok:
            raise SystemExit("no setup token")
        r2 = c.post(
            "/setup.php",
            data={"create_db": "Create / Reset Database", "user_token": tok.group(1)},
        )
        ok_setup = ("success" in r2.text.lower()) or ("Database has been" in r2.text)
        print("setup", r2.status_code, "ok" if ok_setup else "check", len(r2.text))

        r3 = c.get("/login.php")
        tok2 = re.search(r"user_token' value='([a-f0-9]+)'", r3.text)
        if not tok2:
            raise SystemExit("no login token")
        r4 = c.post(
            "/login.php",
            data={
                "username": "admin",
                "password": "password",
                "Login": "Login",
                "user_token": tok2.group(1),
            },
        )
        logged = ("Vulnerability" in r4.text) or ("Welcome" in r4.text) or ("logout.php" in r4.text)
        print("login", r4.status_code, "ok" if logged else "FAIL", r4.url)
        r5 = c.get("/vulnerabilities/sqli/")
        print("sqli", r5.status_code, "User ID" in r5.text or "user_id" in r5.text.lower())


if __name__ == "__main__":
    main()
