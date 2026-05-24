# Development Roadmap

## Milestone 1: Core Platform ✅
- Architecture & schema design
- FastAPI application skeleton
- SQLAlchemy models + Alembic
- Scope enforcement middleware
- Target & scan CRUD APIs

## Milestone 2: Scanning Engine ✅
- Async web crawler
- Form/API/GraphQL detection
- Playwright browser engine
- robots.txt / sitemap.xml parsing

## Milestone 3: Fuzzing & Recon ✅
- Multi-vector fuzz engine
- Baseline comparison & anomaly detection
- Secret discovery module
- JavaScript analyzer

## Milestone 4: AI Integration ✅
- LLM provider abstraction (OpenAI/Ollama)
- Agent orchestration
- Task planner & memory engine
- Tool execution router
- Ollama health check + reliability (think=false, finding caps)

## Milestone 5: UI & Reporting ✅
- Next.js dashboard
- Live scan progress & events
- HTML / Markdown / JSON / SARIF reports
- PDF reports (ReportLab) with full AI notes + per-finding analysis
- CVSS scoring

## Milestone 5b: Credential & Active Exploit ✅
- Wordlist spray (`user.txt` × `passwords.txt`) with caps
- Username enumeration (WordPress, blog authors, FIO variants)
- Admin login form detection and spray
- Docs: `docs/CREDENTIAL_SPRAY.md`

## Milestone 6: Production Readiness ✅
- Docker Compose stack
- Unit & integration tests
- Documentation & setup scripts

## Milestone 7: Extended Methodology (Xalgorix-inspired) ✅
- 24-phase methodology API
- Recon (crt.sh), directory discovery, WAF detection
- Fuzz finding re-verification
- Scan pause / resume
- Scan events feed
- Discord webhooks
- Custom scan instructions → AI planner
- Global findings API
- Auto PDF on scan complete

## Backlog / In Progress

| Item | Priority | Notes |
|------|----------|-------|
| Methodology phase picker UI | Medium | Backend ready; polish `NewScanForm` |
| Phase selection in report export | Medium | User request — filter report by phases |
| Ollama model picker in UI | Medium | Avoid manual `.env` edits |
| WebSocket live progress | Low | Events API exists; WS optional |
| Fix `test_classify_dual_anomaly_confirmed` | Low | Pre-existing test failure |
| PostgreSQL production hardening | Medium | SQLite fine for local dev |

## Known Issues

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) and [PROJECT_STATE.md](PROJECT_STATE.md).

- **Ollama 30B+ models:** OOM / HTTP 500 — use 7B–8B models
- **Frontend port:** Default 4000 in `package.json`; ensure CORS matches actual UI port
