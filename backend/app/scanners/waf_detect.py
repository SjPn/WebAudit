"""WAF / CDN / block page detection."""

from app.scanners.http_client import ScopedHttpClient
from app.scanners.types import ScanFinding

WAF_SIGNATURES: list[tuple[str, str]] = [
    ("cloudflare", "Cloudflare"),
    ("cf-ray", "Cloudflare"),
    ("akamai", "Akamai"),
    ("incapsula", "Imperva Incapsula"),
    ("sucuri", "Sucuri"),
    ("awsalb", "AWS ALB/WAF"),
    ("blocked", "Generic block page"),
    ("access denied", "Access denied page"),
    ("attention required", "Cloudflare challenge"),
    ("render", "Render edge"),
    ("roobert", "Render block page font"),
]

BLOCK_TITLES = ("<title>blocked</title>", "<title>access denied</title>", "<title>403 forbidden</title>")


def is_waf_or_block_response(status: int, body: str, headers: dict | None = None) -> tuple[bool, str]:
    bl = (body or "").lower()
    hdr = {k.lower(): v.lower() for k, v in (headers or {}).items()}
    combined = bl + " " + " ".join(hdr.values())
    for sig, name in WAF_SIGNATURES:
        if sig in combined:
            return True, name
    for title in BLOCK_TITLES:
        if title in bl:
            return True, "Block page HTML"
    if status == 403 and len(body) > 5000 and "blocked" in bl:
        return True, "403 block page"
    return False, ""


async def detect_waf(http: ScopedHttpClient, base_url: str) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    try:
        normal = await http.get(base_url)
        probe_url = f"{base_url.rstrip('/')}/?id={{%22__proto__%22:{{%22x%22:1}}}}"
        probe = await http.get(probe_url)
    except Exception:
        return findings

    for label, resp in (("baseline", normal), ("probe", probe)):
        blocked, name = is_waf_or_block_response(
            resp.status_code, resp.text or "", dict(resp.headers)
        )
        if blocked:
            findings.append(
                ScanFinding(
                    title=f"WAF/CDN detected ({name}) on {label} response",
                    category="waf",
                    severity="info",
                    description=(
                        "Edge protection may block fuzz payloads — findings from blocked "
                        "responses should be treated as false positives."
                    ),
                    evidence={
                        "attack_type": "waf_detect",
                        "waf": name,
                        "label": label,
                        "status": resp.status_code,
                        "confirmed": True,
                    },
                    confirmed=True,
                )
            )
    return findings
