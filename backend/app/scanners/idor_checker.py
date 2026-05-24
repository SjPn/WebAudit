"""IDOR / BOLA — substitute numeric/UUID IDs in URLs and params."""

import re
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

ID_RE = re.compile(r"^\d{1,12}$")
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)


def _alt_id(value: str) -> str | None:
    if ID_RE.match(value):
        n = int(value)
        return str(n + 1) if n > 0 else "2"
    if UUID_RE.match(value):
        return value[:-1] + ("0" if value[-1] != "0" else "1")
    return None


async def check_idor(http: ScopedHttpClient, endpoints: list) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    seen: set[str] = set()

    for ep in endpoints[:50]:
        parsed = urlparse(ep.url)
        path_parts = parsed.path.split("/")
        changed = False
        new_parts = list(path_parts)
        for i, part in enumerate(path_parts):
            alt = _alt_id(part)
            if alt:
                new_parts[i] = alt
                changed = True
        test_url = urlunparse(parsed._replace(path="/".join(new_parts)))
        key = f"{ep.method}:{test_url}"
        if not changed or key in seen:
            qs = parse_qs(parsed.query)
            for pname, vals in qs.items():
                if pname.lower() in ("id", "user_id", "account_id", "uid", "order_id"):
                    alt = _alt_id(vals[0]) if vals else None
                    if not alt:
                        continue
                    tqs = dict(qs)
                    tqs[pname] = [alt]
                    test_url = urlunparse(parsed._replace(query=urlencode(tqs, doseq=True)))
                    key = f"{ep.method}:{test_url}"
                    changed = True
                    break
        if not changed or key in seen:
            continue
        seen.add(key)

        try:
            if ep.method.upper() == "GET":
                base = await http.get(ep.url)
                test = await http.get(test_url)
            else:
                continue
        except Exception:
            continue

        if base.status_code == 200 and test.status_code == 200:
            bl, tl = len(base.text or ""), len(test.text or "")
            if bl > 100 and tl > 100 and abs(bl - tl) < bl * 0.5 and bl != tl:
                findings.append(
                    ScanFinding(
                        title="Possible IDOR — alternate ID returns similar content",
                        category="idor",
                        severity="high",
                        description=f"Substituted ID in URL; both returned 200 with comparable bodies.",
                        evidence={
                            "original_url": ep.url,
                            "test_url": test_url,
                            "original_len": bl,
                            "test_len": tl,
                        },
                        reproduction_steps=[f"GET {test_url}"],
                        confirmed=False,
                    )
                )
    return findings
