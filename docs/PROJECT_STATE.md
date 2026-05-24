# WEBAUDIT — Project State Snapshot

> **Last updated:** 2026-05-23  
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
| `WORDLISTS_DIR` | `../data/wordlists` |
| `CREDENTIAL_USERNAMES_PATH` | `../data/wordlists/user.txt` (~405 lines) |
| `CREDENTIAL_PASSWORDS_PATH` | `../data/wordlists/passwords.txt` (~10k lines) |
| `MAX_FUZZ_PAYLOADS_PER_PARAM` | `160` |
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

## What Works (verified 2026-05-23)

### Scan engine
- Multi-phase orchestrator: recon, WAF, crawl, dir discovery, security, **active exploit**, secrets, fuzz, verify, browser, OOB, Nuclei (optional)
- CMS probe, WebSocket, auth bypass, business logic / race, cross-role IDOR, session context (`auth_roles`)
- Finding dedup, MITRE ATT&CK / OWASP WSTG tags; 24-phase methodology API; pause/resume; emergency stop
- **Live:** structured `detail`; **`vault_playbook`** (goal/why/techniques) on phase start; **Explain (RAG)** per event
- **Fuzz:** `sqli_core.txt` (28) then `sqli.txt`; progress 65→85%; `MAX_FUZZ_PAYLOADS_PER_PARAM=160`
- **Wordlists:** Vault + SecLists in `data/wordlists/`; `clean_wordlists.py` strips markdown junk from sqli/lfi

### Knowledge bridge (Vault → product)
| Asset | Path | UI / API |
|-------|------|----------|
| RAG index | `data/knowledge/rag_index.json` | AI agents, Live Explain |
| Phase playbooks | `data/knowledge/phase_playbooks.json` | Live `vault_playbook` cards |
| Methodology checklist | `data/methodology/web_checklist.json` | `MethodologyChecklist`, finding follow-up |
| Machine commands | `data/playbooks/machine_commands.json` (~75) | `PlaybookHints` on Live tab |
| Wordlists | `data/wordlists/*.txt` | Fuzz, secrets, dir, credentials |

### Active exploit & credentials
- Spray: `user.txt` × `passwords.txt` + username enum — [CREDENTIAL_SPRAY.md](CREDENTIAL_SPRAY.md)
- WordPress REST, `?author=N`, admin login detection + spray

### Reporting
- PDF (primary in UI): executive summary (markdown), AI notes, findings + **manual follow-up** from checklist, scan activity log
- `GET /api/v1/scans/{id}/reports/pdf/download`

### AI layer
- Agents: planner, recon, **vulnerability (RAG)**, retester, **reporting (RAG)**
- `GET /api/v1/ai/health` — model `qwen3-coder:30b`, Qwen3 `think: false`
- `POST /api/v1/ai/scans/{id}/analyze` — background job with progress
- `POST /api/v1/scans/{id}/events/{event_id}/explain` — RAG explain (saves `detail.ai_explanation`)
- `GET /api/v1/findings/{id}/manual-followup` — METHODOLOGY items for manual work

### Frontend
- Dashboard, scan detail (Findings / Endpoints / HTTP / **Live** / AI), global findings
- Finding dialog: vuln refs, AI analysis, **manual checklist**
- No global authorization banner (removed); compact dashboard stats
- **`/red`:** Autonomous Phase A, interactive agent — [RED_TEAM.md](RED_TEAM.md)

## Key Files (knowledge + AI)

```
backend/app/knowledge/rag.py
backend/app/knowledge/phase_playbooks.py
backend/app/knowledge/finding_checklist.py
backend/app/ai/explain.py
backend/scripts/sync_all_knowledge.ps1
backend/scripts/build_vault_rag_index.py
data/knowledge/rag_index.json
data/knowledge/phase_playbooks.json
data/methodology/web_checklist.json
data/playbooks/machine_commands.json
frontend/src/components/scan/ScanEventDetailContent.tsx
frontend/src/components/FindingDetailDialog.tsx
```

## Known Issues / Gaps

| Issue | Notes |
|-------|--------|
| Ollama 30B | OOM / HTTP 500 possible on long AI runs; `OLLAMA_MAX_FINDINGS=3` mitigates |
| Vault re-import alone | Shrinks wordlists — always run **full** `sync_all_knowledge.ps1` (SecLists after Vault) |
| Machine writeups | In playbooks JSON only, not in fuzz wordlists (by design) |
| AD/Kerberos content in Vault | Not automated — web-DAST scope |
| `test_verifier.py::test_classify_dual_anomaly_confirmed` | May fail |

## Recent Work (2026-05-23)

1. **Vault RAG** — BM25 index, vuln/report agents, Live Explain, PDF manual follow-up
2. **Phase playbooks** in Live (`vault_playbook`)
3. **Finding → checklist** API + UI
4. **Full knowledge sync** script + operator `.env` (30B only)
5. Wordlists: `sqli_core`, fuzz 160, SecLists merge, checklist + playbooks UI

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
