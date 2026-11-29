# Результаты проверки FP / FN (2026-11-27)

## Стенды

| Стенд | Назначение | URL |
|-------|------------|-----|
| **example.com** | Negative control — не должно быть exploit-class FP | `https://example.com/` |
| **DVWA Docker** | Known vulns — SQLi, XSS, Stored XSS, DOM XSS, LFI, headers | `http://127.0.0.1:8088/` |

> На этой машине порт **8081** занят `EUSAProcess` (CA) → DVWA перенесён на **8088**.

## Итог прогона

Источник: `data/benchmarks/last-fp-fn-check.json`  
API во время прогона: `http://127.0.0.1:8001` (чистый uvicorn; `:8000` был занят «зомби»-процессами).

| Portal | Result | Детали |
|--------|--------|--------|
| example-negative | **PASS** | FP violations = **0** (7 findings только headers/policy — допустимо) |
| local-dvwa | **PASS** | Все expected signals найдены (включая DOM XSS после фикса seed URL) |

**Suite: 2/2 PASS**

## Что считается успехом

- **FP:** нет critical/high exploit-классов на безопасной цели (по `forbidden_signals` каталога).
- **FN:** на DVWA есть подтверждённые SQLi, XSS (в т.ч. stored), DOM XSS, LFI, security-headers.

## Исправления в ходе проверки

1. DVWA → порт **8088** (конфликт с EUSA на 8081).
2. Browser-фаза всегда прогоняет `crawl_seed_urls` (иначе FN по DOM XSS, если `xss_d` не попал в sample endpoints).
3. Каталог JSON читается с `utf-8-sig` (BOM от PowerShell).

## Как повторить

```powershell
docker run -d --name webaudit-dvwa -p 8088:80 vulnerables/web-dvwa:latest
cd backend
.\.venv\Scripts\python.exe scripts\setup_dvwa.py http://127.0.0.1:8088
.\.venv\Scripts\python.exe -u scripts\run_benchmark_validation.py `
  --portal example-negative --portal local-dvwa `
  --timeout 1800 --poll 10 `
  --report ..\data\benchmarks\last-fp-fn-check.json
```

Полный каталог: `data/benchmarks/vulnerable_portals.json` · docs: `docs/BENCHMARK_VALIDATION.md`.
