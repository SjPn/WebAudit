# WEBAUDIT — Project State Snapshot

> **Last updated:** 2026-11-29 (Coolify: docker-compose.coolify.yml + relative /api; GitHub push)
> **Purpose:** Canonical snapshot for developers and AI agents. Read this before large changes.

## Repository

| Item | Value |
|------|--------|
| Path | `e:\MyPyPro\WEBAUDIT` |
| Stack | FastAPI + SQLAlchemy (async) + SQLite/PostgreSQL, Next.js 15 + Tailwind |
| Backend | `http://localhost:8000` — `uvicorn app.main:app --reload` |
| Frontend | `http://127.0.0.1:4000` (`npm run dev`); Windows: `npm run dev:3000` if 4000 blocked |
| Ollama | `http://localhost:11434` |
| DB (dev) | `sqlite+aiosqlite:///./webaudit.db` |
| Red | `/red` UI, API `/api/v1/red/*` (embedded, not `:8100`) |
| Vault (external) | `E:\Other\PenTest\Vault` — source for wordlists, RAG, checklist, playbooks |
| SecLists (external) | `E:\SecLists-master` — merge into `data/wordlists/` |

## Environment (current operator setup)

| Variable | Value / note |
|----------|----------------|
| `AI_PROVIDER` | `ollama` |
| `OLLAMA_MODEL` | `qwen3-coder:30b` (operator choice — single model for all AI) |
| `OLLAMA_RAG_MODEL` | `qwen3-coder:30b` (vuln, reporting, Live Explain) |
| `OLLAMA_MAX_FINDINGS` | `3` (cap per scan for 30B) |
| `RAG_ENABLED` | `true` |
| `RAG_INDEX_PATH` | `../data/knowledge/rag_index.json` (~1005 chunks) |
| `VAULT_PATH` | `E:/Other/PenTest/Vault` |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` |
| `HTTP_VERIFY_TLS` | `true` by default; set `false` only for authorized targets with broken TLS chains |
| `WORDLISTS_DIR` | `../data/wordlists` |
| `CREDENTIAL_USERNAMES_PATH` | `../data/wordlists/user.txt` (~405 lines) |
| `CREDENTIAL_PASSWORDS_PATH` | `../data/wordlists/passwords.txt` (~10k lines) |
| `MAX_FUZZ_PAYLOADS_PER_PARAM` | `160` |
| `SCAN_STALE_HOURS` | `6` — watchdog marks `running/pending/paused` scans older than this as `error` |
| `MAX_CONCURRENT_SCANS` | `2` — parallel scan queue (extras wait for a slot) |
| `RED_REQUIRE_AUTHORIZATION` | `false` |
| CORS | localhost `4000`, `3000`, `5173` (+ regex optional) |

See `.env.example`. **Do not commit `.env`.**

## Knowledge sync (one command)

```powershell
cd e:\MyPyPro\WEBAUDIT
powershell -File backend\scripts\sync_all_knowledge.ps1
```

Order: Vault wordlists → SecLists merge → clean sqli/lfi → methodology checklist → HTB playbooks → **RAG index**.  
Then restart backend.

## What Works (verified 2026-08-28)

### Scan engine
- Multi-phase orchestrator: recon, WAF, crawl, dir discovery, security, **active exploit**, secrets, fuzz, verify, browser, OOB, Nuclei (optional)
- CMS probe, WebSocket, auth bypass, business logic / race (response-hash TOCTOU), cross-role IDOR, **AuthZ playbooks** (A→B object replay), session context (`auth_roles`)
- **Coverage honesty:** Live diagnostic if IDOR selected without 2 roles; browser-off gap when XSS selected; auto-run IDOR+AuthZ when `auth_roles ≥ 2`; **`GET /scans/{id}/coverage`** score 0–100 + gaps; summary on scan complete + PDF appendix; `ScanResponse.coverage`
- **Stored XSS** (active): inject unique marker → re-fetch view pages; **DOM XSS** (browser): hash/query sinks + innerHTML/document.write hooks
- Finding dedup, MITRE ATT&CK / OWASP WSTG tags; 24-phase methodology API; pause/resume; emergency stop
- **Live:** structured `detail`; **`vault_playbook`** on phase start; **`detail.result`** with **`result_role`**: `summary` (итог фазы), `progress` (fuzz/план), `probe` (одна проверка), `finding`; ответ сервера — отдельно «Ответ сервера / вывод»; **Explain (RAG)** per event
- **Fuzz:** `sqli_core.txt` (28) then `sqli.txt`; progress 65→85%; `MAX_FUZZ_PAYLOADS_PER_PARAM=160`
- **Wordlists:** Vault + SecLists in `data/wordlists/`; `clean_wordlists.py` strips markdown junk from sqli/lfi
- **Exposure verification:** sensitive paths are content-fingerprinted; 200 responses that are SPA catch-all shells are rejected; `.env`, `.git`, OpenAPI, archives, SQL dumps, directory listings, credential configs and phpinfo have dedicated signatures
- **JavaScript exposure:** same-origin scripts are crawled, source maps are fetched/validated, and secret-like assignments are reported with masked values
- **Cache audit:** safe cache/CDN header inspection plus harmless replay; no cache poisoning/deception by default
- **Adaptive pacing:** repeated target 403/429 responses trigger exponential backoff and stop further outbound requests after the threshold
- **Transport coverage:** target preflight fails the scan explicitly on TLS/network errors; `HTTP_VERIFY_TLS=false` is an opt-in escape hatch for authorized targets with broken certificate chains
- **Diagnostics:** unavailable OOB infrastructure is shown in Live as an inconclusive diagnostic, not saved as a vulnerability finding
- **HTTP history:** transaction buffers are flushed per client/phase, so requests from later phases are not dropped
- **Scan quality (2026-11-24):** fuzz/active timeboxes; nuclei+oob before fuzz; collapse-dedup by (category,param); Luhn/sensitive triage; auth-bypass marker filters; SQLi echo→`needs_verify`; skip length-only fuzz anomalies; monotonic progress floor; Full→balanced preset caps; PDF on STOPPED; group Jira export. Retest sportguide: 113→19 findings, ~31 min complete (was ~4h stuck in fuzz)
- **Benchmark suite (2026-11-24):** catalog + local DVWA `:8081`; auth CSRF/`user_token` + verify_url; active XSS/LFI; fuzz param priority (skip security/csrf); XSS verifier keeps unescaped reflection; secrets timebox; nuclei sandbox kill-on-timeout. Retest: example FP PASS; DVWA SQLi+XSS+LFI PASS; testasp/Altoro PASS
- **Depth P0–P2 (2026-11-24):** UI Second role banner + requirement alerts; `stored_xss.py`; `authz_playbooks.py`; Playwright sink hooks; `oob_scanner` expanded SSRF/XXE catalog + path guesses; race even in safe_mode (limited n=4) with body fingerprint diff
- **Lab QA (2026-11-25):** Suite `example-negative` + `local-dvwa` + `acunetix-testasp` + `altoro-testfire` → **4/4 PASS** (0 FN vs catalog expected). DVWA retest: SQLi/XSS/LFI + **Stored XSS** (`mtxMessage`) + **DOM XSS** (Playwright `default=` / `document.write`) verified; IDOR noise fixed (object-id URLs only); cookie domain + watchdog PENDING fixes
- **Roadmap 16 (2026-11-25):** `login_hardening` (popular spray + lockout + login SQLi/sanitize); `second_order_sqli`; OOB form blind XSS; `authz_vertical`; OpenAPI/GraphQL seeds in crawl; race playbooks; Lab/DVWA preset; Live `attack_type` filter; client delivery pack MD; `GET /scans/threat-model`; `MAX_CONCURRENT_SCANS` queue; GH Actions `benchmark.yml`
- **Retest after roadmap 16:** `example-negative` + `local-dvwa` → **2/2 PASS** (~9.4 мин). DVWA: 33 findings; login SQLi bypass verified + auth-lockout×4 + default creds; stored/DOM XSS still PASS; report `data/benchmarks/last-roadmap16.json`
- **Client assurance (2026-11-25):** `POST /scans/readiness` — predicted coverage + blockers; preset **Client assurance** (2 роли + browser обязательны); executive/client pack всегда пишут что DAST ≠ «безопасно»; `client_sleep_ok` всегда `false`; UI readiness panel на New Scan
- **Logic/crypto DAST pack (2026-11-26):** JWT — `alg=none` detect+probe, HMAC weak-secret crack, no-exp / long TTL; mass-assignment; JSON price/role tamper; `workflow_bypass`
- **Crypto SAST-lite (2026-11-26):** `crypto_sast_lite.py` в фазе secrets — MD5/SHA1(password), DIY XOR, Math.random→token, AES-ECB, hardcoded keys, JWT alg=none в коде; источники: `.env`/config/JS + **embedded source maps**. Усиливает продукт без доступа к приватному репо; полный SAST по закрытому коду — отдельно в CI
- **SMB «Для бизнеса» (2026-11-26):** вкладка `/smb` + API `/api/v1/smb/*` — Health score, топ-3 owner-шага (RU), confirmed-only отчёт, malware/blacklist heuristics, CMS/plugin hygiene catalog, wizard start, weekly `smb_monitors`, conditional seal. Полный DAST/Red не заменяется; панель на странице скана + owner-hint в finding dialog
- **Best-product 12 (2026-11-26, additive `/api/v1/product/*`):** (1) proof-first SMB proofs + proof-pack; (2) session keep-alive + crawl skip logout; (3) coverage map (URLs/forms/API); (4) Postman import → seeds; (5) ASM health diff + Discord/Telegram alerts; (6) `POST /product/cms/sync` WordPress.org; (7) malware IOC JSON (YARA-like); (8) SARIF + `.github/workflows/sarif-gate.yml`; (9) multi-client via `client_name` + `/product/clients`; (10) agentic plan / retest options; (11) OWASP/PCI/GDPR hygiene packs; (12) fix recipes + optional Cloudflare HSTS (`CLOUDFLARE_*`)
- **Proof-lite + SPA DeepScan-lite (2026-11-26):** Invicti-style *safe* proofs — SQLi version marker (`WEBAUDIT_VER`/@@version), LFI passwd excerpts, XSS/DOM marker context in `evidence.proof_of_exploit` (`proof_style=safe_marker`). Browser `deep_scan_spa` captures XHR/fetch + client routes → `scan.config.spa_surface` + Endpoint seeds (`spa_xhr`/`spa_route`). **IAST agent not planned** for SMB core.
- **UX Owner/Specialist (2026-11-26):** шапка переключатель режимов; nav у владельца без Findings/Targets/Red; New Scan — 3 пресета (Быстрая / Полный / Для бизнеса); страница скана — `ScanResultHero` + панели в «Дополнительно»; finding card — что это → proof → что сделать; owner фильтрует fuzz/FP шум; chrome RU
- **UX pass 2 (2026-11-26):** `ScoreRing` + «Оценка защиты»; `vulnExplain` / `vuln_explain_ru` — тип находки, «что значит», «как проверяли»; PDF на RU (мета, находки, proof); SMB — блок «что проверяем», specialist-экспорт свёрнут; подсказки фаз в hero; toolbar tooltips; таблица находок RU
- **UI light redesign (2026-11-26):** светлая teal/slate палитра (убран `html.dark`); шрифт Manrope + IBM Plex Mono; шапка без `overflow-x-auto` (nav `flex-wrap`, без белого бегунка); soft shadows / glass-card; hero на панели; badges/alerts/severity под light theme
- **In-app help (2026-11-26):** `/help` — полная инструкция по режиму; плавающая «Помощь» (drawer) для owner+specialist; `helpContent.ts` + `HELP_GLOSSARY` (термин → практика); отчёты/SARIF объяснены для неспециалиста; SMB-экспорт с подписями

### Knowledge bridge (Vault → product)
| Asset | Path | UI / API |
|-------|------|----------|
| RAG index | `data/knowledge/rag_index.json` | AI agents, Live Explain |
| Phase playbooks | `data/knowledge/phase_playbooks.json` | Live `vault_playbook` cards; scan **module-guide** |
| Finding guidance (RU) | `data/knowledge/finding_guidance.json` | Finding card: impact, prevalence, remediation + OWASP links; `evidence.guidance` on new findings |
| Exposed file body | `evidence.excerpt` (≤12k, `FINDING_BODY_EXCERPT_MAX_CHARS`) | Secrets/dir_discovery findings + PDF; UI block «Содержимое ответа сервера»; для `/graphql` подтверждение handshake для снижения ложных срабатываний |
| Methodology checklist | `data/methodology/web_checklist.json` | `MethodologyChecklist`, finding follow-up (общий checklist) |
| **Manual playbooks** | `backend/app/knowledge/manual_playbooks.py` | **Конкретные шаги** в finding: payload + curl/sqlmap/dalfox/ffuf по категории |
| Manual follow-up glue | `backend/app/knowledge/manual_followup.py`, `finding_checklist.py` | API `manual-followup`, UI `FindingManualFollowupSection`, PDF |
| Machine commands | `data/playbooks/machine_commands.json` (~75) | `PlaybookHints` on Live tab |
| Infra playbooks | `data/knowledge/infra_playbooks.json` | Infra panel, finding AD/cloud/mobile hints |
| Wordlists | `data/wordlists/*.txt` | Fuzz, secrets, dir, credentials |
| Cache audit | `backend/app/scanners/cache_audit.py` | Safe cache headers, private/cacheable response check, harmless replay |

### Active exploit & credentials
- **credential_brute** module: `user.txt` × `passwords.txt` in repo; full dict when `safe_mode` off — [CREDENTIAL_SPRAY.md](CREDENTIAL_SPRAY.md)
- Live emits **Login attempt N/M** with `command` + `response_summary` every ~40 tries; scan page banner while `current_phase=credential_brute`
- Credential spray: UI choice **top500** (`passwords-top500.txt`) vs **full** (~10k); analysis in `data/wordlists/credential_analysis.json`; rebuild: `backend/scripts/build_credential_toplists.py`
- WordPress REST, `?author=N`, admin login detection + spray

### Infra tools (shell / nmap / metasploit / AD-cloud-mobile)
- **`infra` scan module** — phase `infra_tools`: nmap + Metasploit HTTP aux in Kali container
- **Sandbox:** `docker compose -f docker-compose.red.yml up -d red-sandbox` → `INFRA_SANDBOX_CONTAINER=webaudit-red-sandbox`
- **API:** `POST /api/v1/scans/{id}/infra/exec`, `POST …/infra/tool`, `GET …/infra/playbooks`
- **UI:** Kali panel under «Дополнительно» on scan page; Red preset enables `infra`
- **AI:** `sandbox_exec`, `nmap_scan`, `nuclei_scan` when `INFRA_AI_TOOLS_ENABLED=true`
- **Playbooks:** `data/knowledge/infra_playbooks.json` + `import_vault_infra_playbooks.py`; finding **infra_hints**

### Reporting
- PDF (primary in UI): executive summary (markdown), AI notes, findings + **manual follow-up** from checklist, **short** scan activity log (appendix)
- PDF: Arial/DejaVu TTF (`pdf_fonts.py`) — Cyrillic labels no longer render as black squares
- PDF activity: findings first; journal filters routine 404 dir probes + fuzz progress; caps per module
- PDF builder escapes XML in finding text (fixes 500 on XSS/HTML in reproduction steps)
- `GET /api/v1/scans/{id}/reports/pdf/download`

### AI layer
- Agents: planner, recon, **vulnerability (RAG)**, retester, **reporting (RAG)**
- `GET /api/v1/ai/health` — model `qwen3-coder:30b`, Qwen3 `think: false`
- `POST /api/v1/ai/scans/{id}/analyze` — background job with progress
- `POST /api/v1/scans/{id}/events/{event_id}/explain` — RAG explain (saves `detail.ai_explanation`)
- `GET /api/v1/findings/{id}/manual-followup` — METHODOLOGY + **конкретные шаги** + guidance; `?mode=soc` adds SOC block
- `GET /api/v1/findings/{id}/soc` — confidence, IOCs, SOC playbook, MITRE, HAR hint
- `PATCH /api/v1/findings/{id}` — **triage** (`confirmed` / `false_positive` / `needs_client` / `investigating`) + comment + `related_finding_ids`
- `GET /api/v1/findings/{id}/export?format=jira|gitlab|csv|siem|observables`
- `GET /api/v1/scans/{id}/compare?baseline=` — regression diff (new/resolved/triage changes)
- `GET /api/v1/scans/{id}/attack-chains` — suggested attack paths
- `GET /api/v1/scans/{id}/report-markdown` — executive + technical appendix (MD)
- `GET /api/v1/scans/{id}/findings/export.csv`
- Target fields: `client_name`, `environment`, `business_context`, `scope_notes`, `roe_restrictions` (scope banner on scan page)
- Retest: `POST /scans` with `config.retest_from_scan_id` — seeds crawl from previous finding URLs
- **Finding retest:** `POST /api/v1/findings/{id}/retest` — scoped scan with `retest_urls` + `retest_attack_types` from evidence
- Webhooks: `SOAR_WEBHOOK` (JSON SIEM payload), `WEBHOOK_CONFIRMED_ONLY` (default true)
- `GET /api/v1/scans/{id}/module-guide` — что делал каждый включённый модуль + `after_scan_ru`

### Scan / report management
- `PATCH /scans/{id}` — `hidden`; `DELETE` soft-delete; `POST …/restore`; `DELETE …/permanent`
- `GET/DELETE /scans/{id}/reports` — list/delete PDF files
- **Scan watchdog:** startup + 30‑min loop reconciles stale scans; `POST /scans/reconcile-stale`; `ScanResponse.stale` + UI badge «завис»
- UI: **Скрыть / Удалить / Навсегда** on scan page; checkbox **Скрытые** on dashboard

### Frontend
- **Dashboard** (`/`) — сводка сканов, critical/high, недавние сканы
- **Новый скан** (`/scans/new`) — Quick default, onboarding banner
- **Находки** (`/findings`) — глобальный список с фильтром severity
- Dashboard, scan detail (Findings / Endpoints / HTTP / **Live** / AI), global findings
- Finding dialog: **План действий** (суть → влияние → исправить → перепроверка), vuln refs, **Pentest / SOC tabs**, triage, export, manual checklist, remediation
- Findings table: collapsible groups (headers, CSRF, discovery); titles without `[Verified]` prefixes
- New scan: URL + **Запустить** first; **Quick** preset default (no fuzz, ~3–8 min); advanced settings collapsed
- Targets page (`/targets`): authorized-only filter, bulk cleanup of unauthorized targets without scans
- Scan list: **завис** badge for stale running scans
- Scan page: **Scope & ROE banner**, attack chains, scan diff, report MD templates (caring executive tone)
- No global authorization banner (removed); compact dashboard stats
- **`/red`:** Autonomous Phase A, interactive agent — [RED_TEAM.md](RED_TEAM.md)

## Key Files (knowledge + AI)

```
backend/app/knowledge/rag.py
backend/app/knowledge/phase_playbooks.py
backend/app/knowledge/finding_checklist.py
backend/app/knowledge/manual_followup.py
backend/app/knowledge/manual_playbooks.py
backend/app/ai/explain.py
backend/scripts/sync_all_knowledge.ps1
backend/scripts/build_vault_rag_index.py
data/knowledge/rag_index.json
data/knowledge/phase_playbooks.json
data/methodology/web_checklist.json
data/playbooks/machine_commands.json
frontend/src/components/scan/ScanEventDetailContent.tsx
frontend/src/components/findings/FindingManualFollowupSection.tsx
frontend/src/components/findings/FindingActionPlan.tsx
frontend/src/components/findings/FindingDetailsCollapsible.tsx
frontend/src/components/FindingDetailDialog.tsx
```

## Known Issues / Gaps

| Issue | Notes |
|-------|--------|
| Ollama 30B | OOM / HTTP 500 possible on long AI runs; `OLLAMA_MAX_FINDINGS=3` mitigates |
| Vault re-import alone | Shrinks wordlists — always run **full** `sync_all_knowledge.ps1` (SecLists after Vault) |
| Machine writeups | In playbooks JSON only, not in fuzz wordlists (by design) |
| AD/Kerberos content in Vault | Not automated — web-DAST scope |
| Invalid target TLS chain | Scan stops during preflight by default; use a trusted chain or opt in to `HTTP_VERIFY_TLS=false` for authorized testing |

## Recent Work (through 2026-08-28)

1. **Vault RAG** — BM25 index, vuln/report agents, Live Explain, PDF manual follow-up
2. **Phase playbooks** in Live (`vault_playbook`)
3. **Finding → checklist** API + UI
4. **Full knowledge sync** script + operator `.env` (30B only)
5. Wordlists: `sqli_core`, fuzz 160, SecLists merge, checklist + playbooks UI
6. Exposure verifier, JS source-map/credential checks, safe cache audit and adaptive 403/429 backoff (2026-08-27)
7. Transport preflight, diagnostic-only OOB failures, accurate directory probe counts and per-phase HTTP history flushing (2026-08-27)
8. **Manual playbooks** — category-specific verification steps (payload, expect, CLI) for all major finding types; sqlmap/dalfox/ffuf/jwt_tool hints (2026-08-28)
9. **Finding follow-up enrich** — confidence badge, baseline/payload diff, HTTP transaction link, PoC markdown, Burp raw, staging gate, SQLi DB variants (2026-08-28)
10. **Benchmark validation** — catalog of public vuln labs + `example.com` negative control; `run_benchmark_validation.py`, API `/api/v1/benchmarks/*`, docs `BENCHMARK_VALIDATION.md` (2026-08-29)
11. **Fuzz FP/FN tuning** — skip static assets, reflection noise filter, form-based SQLi targets, fuzz endpoint prioritization (2026-08-29)
12. **Client-care remediation** — caring tone, fix options, `GET /findings/{id}/remediation`, PDF intro (2026-08-30)
13. **Client-care UX pack (10 пунктов)** — copy commands, retest из finding, группы дубликатов, SLA/business context, режим «Для руководства», webhook caring-snippet, why_not_100%, Jira assignee, scan compare progress (2026-08-30)
14. **Scan quality hardening** — fuzz/active timebox, nuclei early, collapse-dedup, sensitive-data Luhn, auth-bypass markers, SQLi needs_verify, monotonic progress, Full (balanced) preset, group Jira export, PDF on stop (2026-11-24)
14. **Finding «План действий»** — карточка находки: 5 блоков (суть → влияние → **как сейчас** + антипаттерн-сниппет → исправить → перепроверка); `current_state_ru` / `vulnerable_snippet` из remediation API; готовые curl/команды с копированием; ссылки, Evidence JSON, checklist — в свёрнутом «Технические детали» (2026-11-27)

## Operator Checklist

```powershell
# Knowledge (after Vault/SecLists changes)
cd e:\MyPyPro\WEBAUDIT
powershell -File backend\scripts\sync_all_knowledge.ps1

cd backend; .\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 0.0.0.0 --port 8000

cd frontend; npm run dev:3000   # if 4000 blocked

curl.exe http://localhost:8000/api/v1/ai/health
curl.exe http://localhost:8000/api/v1/scans/options
```

## Agent Instructions

- Read this file + `docs/ARCHITECTURE.md` + `docs/VAULT_INTEGRATION.md` + `docs/WORDLISTS.md`.
- Do not commit unless user asks; never commit `.env`.
- **Update this file** after significant changes (date + sections above).
