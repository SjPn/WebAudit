# WEBAUDIT — Agent Guide

For Cursor / AI assistants working in this repository.

## Start Here

1. **[docs/PROJECT_STATE.md](docs/PROJECT_STATE.md)** — canonical snapshot (features, env, sync, file map)
1b. **[docs/CAPABILITIES.md](docs/CAPABILITIES.md)** — product capabilities / covered tasks (RU)
2. **[docs/USER_GUIDE.md](docs/USER_GUIDE.md)** — beginner scanner guide (RU)
2. **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — system design, DB schema, API routes
3. **[docs/VAULT_INTEGRATION.md](docs/VAULT_INTEGRATION.md)** — Vault wordlists, RAG, checklist, playbooks
4. **[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)** — Ollama, ports, sync order
5. **[docs/BENCHMARK_VALIDATION.md](docs/BENCHMARK_VALIDATION.md)** — FP/FN checks on known vuln labs

## Project Rules

- **Authorized testing only** — never remove scope/authorization checks.
- **Do not commit** unless the user explicitly requests it.
- **Do not edit** `.env` with real secrets in commits; use `.env.example`.
- Match existing patterns in neighboring files; avoid drive-by refactors.
- Backend changes need **uvicorn restart**; frontend hot-reloads.

## Ports

| Service | Default URL |
|---------|-------------|
| API | `http://localhost:8000` |
| UI | `http://127.0.0.1:4000` (`npm run dev`) |
| UI (alt) | `http://127.0.0.1:3000` (`npm run dev:3000` if 4000 blocked) |
| Ollama | `http://localhost:11434` |
| Red UI | `/red` (API `/api/v1/red/*`) |

## Knowledge sync

```powershell
powershell -File backend/scripts/sync_all_knowledge.ps1
```

Vault → SecLists → clean sqli/lfi → methodology → playbooks → RAG index. Restart backend after.

## AI (Ollama)

| Setting | Purpose |
|---------|---------|
| `OLLAMA_MODEL` | Planner, recon, retester |
| `OLLAMA_RAG_MODEL` | Vulnerability, reporting, Live Explain (operator uses same as main: `qwen3-coder:30b`) |
| `OLLAMA_MAX_FINDINGS` | Cap findings per AI run (e.g. `3` for 30B) |
| `RAG_ENABLED` / `RAG_INDEX_PATH` | Vault BM25 chunks |

- Health: `GET /api/v1/ai/health`
- Explain event: `POST /api/v1/scans/{scan_id}/events/{event_id}/explain`
- Finding checklist: `GET /api/v1/findings/{finding_id}/manual-followup` — **конкретные шаги** (playbooks по категории) + METHODOLOGY checklist
- 30B may OOM — see TROUBLESHOOTING.md

## Red / credentials

- Red: [docs/RED_TEAM.md](docs/RED_TEAM.md) — `RED_REQUIRE_AUTHORIZATION=false` default
- Spray: [docs/CREDENTIAL_SPRAY.md](docs/CREDENTIAL_SPRAY.md) — `CREDENTIAL_*_PATH`

## Tests

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pytest tests/ -v
```

After meaningful changes, update **docs/PROJECT_STATE.md** (Last updated + relevant sections).
