# Red team tab (`/red`)

> Embedded module in main WEBAUDIT — API `http://localhost:8000/api/v1/red/*`, UI `/red`.  
> **Not** a separate product on port 8100.

## What the tab is for

Hub for three workflows inspired by Xalgorix, CyberStrike, and CAI:

| Workflow | Where on `/red` | What it does |
|----------|-----------------|--------------|
| **Classic DAST** | «Новый Red team DAST-скан» → `/?preset=red` | Full WEBAUDIT scan in main UI (findings, PDF, AI) |
| **Autonomous (Phase A)** | **Start autonomous** | Auto: start scan → poll → rule follow-ups → FINAL REPORT in transcript |
| **AI Red Agent** | **Start agent engagement** | ReAct agent + tools; needs sandbox for shell commands |

**Sandbox** (Docker Kali: nmap, nuclei, ffuf) is optional for DAST and Phase A; required for interactive agent and for Phase A follow-ups.

## Page layout (top → bottom)

1. **Цель** — Target URL, Objective, Authorization (optional note)
2. **Sandbox** — when Docker is needed
3. **Модули** — links to presets and scan features
4. **Autonomous engagement (Phase A)** — preset + Start autonomous
5. **AI Red Agent** — Start agent engagement
6. **Active** — live transcript; **Open scan →** when `scan_id` exists
7. **Past engagements** — click to reopen transcript

## Autonomous (Phase A) — step by step

1. Backend running on `:8000`
2. Fill **Target URL** (`https://your-site.com`)
3. Choose preset:
   - **Quick** — minutes, smoke test
   - **Full** — medium coverage
   - **Red** — full methodology (30–60+ min)
4. **Start autonomous**
5. Watch **Active** (updates every ~3 s):
   - `[autonomous] Scan id=…`
   - `[scan] phase=fuzz progress=…` (live progress during long scans)
6. On **completed** — read FINAL REPORT in transcript; open scan in main UI for findings/PDF

Backend flow: `POST /api/v1/red/engagements/autonomous` → `WebauditClient.start_scan` (`POST /api/v1/scans/quick`) → poll up to 1 h → `plan_followups` → optional sandbox tools → report.

Code: `red/webaudit_red/agent/autonomous.py`, `backend/app/api/routers/red_team.py`.

## AI Red Agent

1. Same target/objective on the page
2. Start sandbox: `docker compose -f docker-compose.red.yml up -d red-sandbox`
3. Configure LLM in `.env` (`RED_AI_PROVIDER`, `RED_OPENAI_*` or Ollama)
4. **Start agent engagement**
5. Poll **Active** transcript

## Authorization (Red module)

**Disabled by default** for personal use:

- `RED_REQUIRE_AUTHORIZATION=false` (default in `red/webaudit_red/config.py`)
- UI field is optional; no 20-char minimum
- To re-enable for teams: `RED_REQUIRE_AUTHORIZATION=true` and `RED_AUTHORIZATION_FILE=…`

Main WEBAUDIT target allowlist / scope rules still apply to scans.

## Environment (Red-specific)

| Variable | Default | Purpose |
|----------|---------|---------|
| `RED_WEBAUDIT_API_URL` | `http://localhost:8000` | Bridge to main API |
| `RED_REQUIRE_AUTHORIZATION` | `false` | Gate for `/red` engagements |
| `RED_AUTHORIZATION_FILE` | — | Optional file if gate enabled |
| `RED_AUTONOMOUS_POLL_SECONDS` | `5` | Scan poll interval |
| `RED_AUTONOMOUS_SCAN_TIMEOUT_SECONDS` | `3600` | Max wait for scan |

## API quick reference

| Method | Path |
|--------|------|
| GET | `/api/v1/red/health` |
| GET | `/api/v1/red/modules` |
| POST | `/api/v1/red/engagements/autonomous` |
| POST | `/api/v1/red/engagements` |
| GET | `/api/v1/red/engagements/{id}` |

## Related docs

- [PROJECT_STATE.md](PROJECT_STATE.md) — full project snapshot
- [COMPARISON_CYBERSTRIKE_CAI.md](COMPARISON_CYBERSTRIKE_CAI.md) — gaps vs reference tools
- [CREDENTIAL_SPRAY.md](CREDENTIAL_SPRAY.md) — login wordlists (main DAST active phase)
