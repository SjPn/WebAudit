# WEBAUDIT

**AI-assisted web application security testing platform for authorized security testing only.**

WEBAUDIT combines web crawling, Playwright browser automation, multi-vector fuzzing, secret discovery, JavaScript analysis, WAF detection, directory discovery, and AI-powered vulnerability analysis into a local-first pentest orchestration platform.

> ⚠️ **LEGAL NOTICE**: Only test systems you own or have explicit written authorization to assess. Unauthorized access is illegal. This tool enforces domain allowlists, authorization acknowledgement, rate limiting, and audit logging.

## Features

| Module | Capabilities |
|--------|-------------|
| **Authorization** | Mandatory banner, scope enforcement, allowlist-only domains, emergency stop |
| **Methodology** | 24 selectable phases (recon → browser → report), inspired by structured pentest workflows |
| **Crawler** | Recursive crawl, forms, APIs, GraphQL, robots.txt, sitemap.xml |
| **Recon** | Subdomain hints (crt.sh), tech fingerprint |
| **Dir discovery** | Wordlist-based sensitive path discovery |
| **WAF** | WAF/CDN detection before aggressive fuzzing |
| **Browser** | Playwright SPA interaction, screenshots, HAR capture |
| **Fuzzing** | XSS, SQLi, SSTI, SSRF, path traversal, LFI, redirects, command injection, XXE |
| **Verify** | Re-verification pass on fuzz findings |
| **Secrets** | .env, .git, backups, API keys, hardcoded secrets |
| **JS Analyzer** | Endpoints, tokens, source maps, sensitive comments |
| **Credentials** | Active-phase spray: `user.txt` × `passwords.txt` + site username enum (WordPress/blog) |
| **AI Agents** | Planner, Recon, Vulnerability, Reporting, Retester (OpenAI + Ollama) |
| **Reports** | HTML, Markdown, JSON, **PDF**, SARIF — PDF includes full AI notes |
| **Red (embedded)** | `/red` UI, autonomous engagement, optional Kali sandbox |
| **Dashboard** | Live progress, scan events, findings, pause/resume, PDF/HTML export |
| **Notifications** | Optional Discord webhook for high/critical findings |

## Documentation

| Document | Description |
|----------|-------------|
| [docs/CAPABILITIES.md](docs/CAPABILITIES.md) | **Что умеет портал** — задачи, модули, отчёты (RU) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System diagram, schema, API routes |
| [docs/PROJECT_STATE.md](docs/PROJECT_STATE.md) | **Current project snapshot** (for devs & agents) |
| [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) | Ollama, ports, TLS/coverage and common fixes |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Milestones and backlog |
| [docs/COMPARISON_CYBERSTRIKE_CAI.md](docs/COMPARISON_CYBERSTRIKE_CAI.md) | Gap analysis vs CyberStrike & CAI |
| [docs/INTEGRATION_MATRIX.md](docs/INTEGRATION_MATRIX.md) | Xalgorix + CyberStrike + CAI → WEBAUDIT mapping |
| [docs/RED_TEAM.md](docs/RED_TEAM.md) | Red tab: Autonomous Phase A, AI agent, sandbox |
| [docs/CREDENTIAL_SPRAY.md](docs/CREDENTIAL_SPRAY.md) | Wordlist login spray + username enumeration |
| [docs/INFRA_DOCKER.md](docs/INFRA_DOCKER.md) | **When Docker/Kali is required** (infra module, Red preset) |
| [red/README.md](red/README.md) | **WEBAUDIT-Red** — embedded module (`/api/v1/red`, UI `/red`) |
| [AGENTS.md](AGENTS.md) | Guidelines for AI assistants in this repo |

## Quick Start

### Windows

```powershell
.\scripts\install.ps1
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

```powershell
cd frontend
npm install
npm run dev
```

### Linux / macOS

```bash
chmod +x scripts/install.sh && ./scripts/install.sh
cd backend && source .venv/bin/activate && uvicorn app.main:app --reload
cd frontend && npm install && npm run dev
```

### Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

| Service | URL |
|---------|-----|
| API + Swagger | http://localhost:8000/docs |
| UI (default) | http://127.0.0.1:4000 |
| Ollama (optional) | http://localhost:11434 |

## Configuration

Copy `.env.example` to `.env`:

| Variable | Description |
|----------|-------------|
| `DATABASE_URL` | SQLite (dev) or PostgreSQL (prod) |
| `AI_PROVIDER` | `openai`, `ollama`, or `none` |
| `OLLAMA_MODEL` | Local model name — prefer **7B–8B** (e.g. `llama3.2`, `qwen2.5-coder:7b`) |
| `OLLAMA_MAX_FINDINGS` | Max findings per scan sent to LLM (default `4`) |
| `OPENAI_API_KEY` | OpenAI API key when `AI_PROVIDER=openai` |
| `SAFE_MODE_DEFAULT` | Limits aggressive payloads |
| `HTTP_VERIFY_TLS` | Verifies target certificates (default `true`; disable only for authorized broken-chain targets) |
| `DISCORD_WEBHOOK` | Optional alerts for confirmed high/critical findings |
| `NEXT_PUBLIC_API_URL` | Frontend → backend URL (default `http://localhost:8000`) |
| `CREDENTIAL_USERNAMES_PATH` | Local file, one login per line (e.g. `E:/user.txt`) |
| `CREDENTIAL_PASSWORDS_PATH` | Local file, one password per line (e.g. `E:/passwords.txt`) |
| `CREDENTIAL_MAX_ATTEMPTS_FULL` | Max login×password attempts per form when `safe_mode: false` (default `800`) |

### Local AI (Ollama)

```powershell
ollama serve
ollama pull llama3.2
```

```env
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.2
OLLAMA_MAX_FINDINGS=4
```

Check readiness: `GET http://localhost:8000/api/v1/ai/health`

> **Note:** Models like `qwen3-coder:30b` need large RAM/VRAM. If `/api/chat` returns HTTP 500 or Ollama crashes, use a smaller model — see [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

## Usage Workflow

1. **Add target** to allowlist (domain + base URL)
2. **Acknowledge authorization** (`POST /api/v1/auth/acknowledge/{target_id}`)
3. **Start scan** — quick scan or full methodology phases; preflight stops unreachable targets instead of claiming `secure`
4. **Monitor** live events and phase progress; pause/resume if needed
5. **Review findings** — global `/findings` or per-scan; open finding card → **Ручная проверка** (конкретные шаги + METHODOLOGY); use Live coverage counters to distinguish “no findings” from “nothing was reachable”
6. **Run AI analysis** — background job with progress in AI tab
7. **Export** HTML, PDF, or SARIF (re-download PDF after AI for full AI section)
8. **Red** (optional): `/red` → autonomous engagement on authorized targets
9. **Emergency stop** halts the scan immediately

## API (selected)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/auth/banner` | Authorization warning text |
| POST | `/api/v1/scans/quick` | Quick scan (URL + options) |
| POST | `/api/v1/scans/{id}/pause` | Pause scan |
| POST | `/api/v1/scans/{id}/resume` | Resume scan |
| GET | `/api/v1/scans/{id}/events` | Live activity feed |
| GET | `/api/v1/findings` | Global findings list |
| GET | `/api/v1/findings/{id}/manual-followup` | Concrete verification steps + METHODOLOGY checklist |
| GET | `/api/v1/ai/health` | AI / Ollama readiness |
| POST | `/api/v1/ai/scans/{id}/analyze` | Start AI analysis (background) |
| GET | `/api/v1/ai/scans/{id}/analyze/status` | AI job progress |
| GET | `/api/v1/scans/{id}/reports/{format}` | `html`, `md`, `json`, `pdf` |

Full list: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) or `/docs` when the API is running.

## Testing

```bash
cd backend
source .venv/bin/activate  # Windows: .\.venv\Scripts\Activate.ps1
pytest tests/ -v
```

## Project Structure

```
WEBAUDIT/
├── backend/app/
│   ├── agents/          # Scan orchestrator + AI agents
│   ├── scanners/        # Crawler, recon, secrets, WAF, dir discovery, verify
│   ├── fuzzers/         # Fuzz engine + baseline comparison
│   ├── browser/         # Playwright automation
│   ├── payloads/        # Payload catalog + secret patterns
│   ├── reports/         # HTML/MD/JSON/PDF generators
│   ├── ai/              # LLM providers, Ollama health, orchestrator
│   ├── notifications/   # Discord webhook
│   ├── auth/            # Scope, rate limit, audit
│   ├── storage/         # SQLAlchemy models
│   └── api/             # FastAPI routers + methodology
├── frontend/            # Next.js dashboard
├── docs/                # Architecture, state, troubleshooting
├── AGENTS.md            # AI assistant guide
└── scripts/             # Install scripts
```

## Security Controls

- Domain allowlist enforcement on every HTTP request
- No shell execution in tool router (sandboxed)
- Safe mode disables aggressive/time-based payloads
- Credential testing requires explicit approval
- User wordlists only — no breach databases
- Structured audit logging
- Request rate limiting per target

## License

For authorized security testing and educational purposes. Users are responsible for compliance with applicable laws.
