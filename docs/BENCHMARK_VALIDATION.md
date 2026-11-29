# Benchmark validation (FP / FN)

WEBAUDIT can be checked against **known vulnerable public labs** and a **negative control** to measure:

- **False negatives (FN)** — real issues on intentional vuln apps that the scanner missed
- **False positives (FP)** — exploitation-class findings on a safe target (`example.com`)

Catalog: `data/benchmarks/vulnerable_portals.json`

## Prerequisites

1. Backend running: `uvicorn app.main:app --host 127.0.0.1 --port 8000`
2. Authorized testing only — use **only** URLs listed in the catalog (public demos)
3. For HTTP labs (`testphp`, `zero-bank`) no TLS change needed
4. **`demo.testfire.net`** (HTTPS Altoro): certificate may be expired — set `HTTP_VERIFY_TLS=false` in `.env` or preflight fails with TLS error
5. **`testphp.vulnweb.com`**: from some networks the host times out (egress filter or lab outage). Preflight fails in ~20s with `All connection attempts failed` — not a scanner FN until `curl -m 15 http://testphp.vulnweb.com/` returns **200**
6. Full scans can take **15–45 minutes** per portal depending on modules and network
7. Benchmark script uses **120s** HTTP timeout per poll while a scan is running (fuzz can block the API briefly)

## Quick commands

```powershell
cd backend
.\.venv\Scripts\Activate.ps1

# List catalog
python scripts/run_benchmark_validation.py --list

# Single vulnerable lab (FN check)
python scripts/run_benchmark_validation.py --portal acunetix-testphp --report ..\data\benchmarks\last-acunetix.json

# Negative control (FP check) — fast (~few minutes)
python scripts/run_benchmark_validation.py --portal example-negative

# All required portals (skip optional Juice Shop by default)
python scripts/run_benchmark_validation.py --all --report ..\data\benchmarks\last-suite.json

# Include optional portals
python scripts/run_benchmark_validation.py --all --include-optional
```

## Validate an existing scan (no new run)

After you scanned a lab manually in the UI:

```powershell
python scripts/run_benchmark_validation.py --validate-scan acunetix-testphp <SCAN_ID>
```

Or via API:

```http
POST /api/v1/benchmarks/acunetix-testphp/validate/{scan_id}
```

List portals:

```http
GET /api/v1/benchmarks
```

## Catalog portals

| ID | Kind | Purpose |
|----|------|---------|
| `acunetix-testphp` | vulnerable | SQLi + XSS FN baseline |
| `altoro-testfire` | vulnerable | Banking demo SQLi / policy |
| `zero-bank` | vulnerable | Classic training app |
| `juice-shop-demo` | vulnerable (optional) | Modern SPA/API — may be slow |
| `example-negative` | safe | FP baseline — no exploit-class findings |

## Interpreting results

**Expected signals** (`expected_signals`) — if `missed` is non-empty → **FN risk** (scanner did not detect a known issue class).

**Forbidden signals** (`forbidden_signals`) — if `violations` is non-empty → **FP risk** (scanner reported exploit-class issues on safe target).

Each signal uses flexible matchers (`category_in`, `title_regex`, `url_contains`, `severity_in`) so minor title changes do not break the suite.

## Local DVWA port note (Windows)

On some Windows machines **`127.0.0.1:8081` is occupied by `EUSAProcess`** (Certificate Authority End User), which answers **HTTP 400**. Docker DVWA on `:8081` then looks “broken” if you open `http://127.0.0.1:8081/`.

**Fix used in this repo:** map DVWA to **`8088`**:

```powershell
docker run -d --name webaudit-dvwa -p 8088:80 vulnerables/web-dvwa:latest
cd backend
.\.venv\Scripts\python.exe scripts\setup_dvwa.py http://127.0.0.1:8088
```

Catalog entry `local-dvwa` → `http://127.0.0.1:8088/`.

## Adding a local lab (DVWA / WebGoat)

1. Deploy DVWA/WebGoat locally with explicit authorization
2. Add a portal entry to `vulnerable_portals.json` with your `http://127.0.0.1:...` URL
3. Define `expected_signals` for issue classes you can manually confirm
4. Run: `python scripts/run_benchmark_validation.py --portal your-id`

Do not add production or third-party URLs without written authorization.

## Unit tests (no network)

```powershell
pytest tests/test_benchmark_validate.py -v
```

## Tuning after failures

| Failure | Likely cause | Action |
|---------|--------------|--------|
| FN on SQLi/XSS | Crawl depth, WAF, rate limit | Enable crawl + fuzz; check Live for blocked requests |
| FN on headers only | Exploit modules disabled | Use default benchmark modules (not minimal preset) |
| FP on example.com | Over-aggressive fuzz verifier | Review finding evidence; mark triage FP; adjust verifier |
| Scan timeout | Large portal + full modules | Increase `--timeout 3600` or trim `scan_modules_override` |

Update `expected_signals` when you intentionally change scanner behavior — the catalog is the contract for regression quality.
