# WEBAUDIT Platform Architecture

## Overview

WEBAUDIT is a local-first, AI-assisted web application security testing platform for **authorized security testing only**. All operations are gated by scope enforcement, authorization acknowledgement, rate limiting, and audit logging.

## Transport and coverage semantics

Every scan performs a target preflight request before starting modules. The shared `ScopedHttpClient` verifies TLS certificates by default (`HTTP_VERIFY_TLS=true`). A TLS or network failure sets the scan status to `error` and records an inconclusive diagnostic event; the orchestrator does not continue with misleading `secure` module summaries.

For an authorized target with an incomplete certificate chain, `HTTP_VERIFY_TLS=false` can be set in the local `.env` as a temporary escape hatch. This is intentionally opt-in.

Module summaries expose coverage counters such as `pages_visited`, `endpoints_discovered`, `paths_probed`, and `endpoints_tested`. A zero finding count is not a safety claim when those counters are zero. Infrastructure failures (for example, an unavailable OAST/Interactsh registrar) are Live diagnostics and are excluded from persisted vulnerability findings.

## System Diagram

```mermaid
flowchart TB
    subgraph UI["Frontend (Next.js)"]
        Dashboard
        ScopeManager
        ScanConsole
        FindingsViewer
        AIReasoningPanel
    end

    subgraph API["FastAPI API Layer"]
        AuthRouter
        TargetsRouter
        ScansRouter
        FindingsRouter
        ReportsRouter
        AIRouter
        EmergencyStop
    end

    subgraph Core["Orchestration Core"]
        ScanOrchestrator
        ScopeEnforcer
        RateLimiter
        AuditLogger
    end

    subgraph Workers["Async Workers"]
        Crawler
        BrowserEngine
        FuzzEngine
        SecretScanner
        JSCAnalyzer
        CredAuditor
    end

    subgraph AI["AI Layer"]
        PlannerAgent
        ReconAgent
        VulnAgent
        ReportAgent
        ToolRouter
        MemoryEngine
        VaultRAG
    end

    subgraph Knowledge["Knowledge (Vault-derived)"]
        RAGIndex
        PhasePlaybooks
        MethodologyChecklist
        MachinePlaybooks
        Wordlists
    end

    subgraph Storage["Persistence"]
        PostgreSQL
        Redis
        FileStore
    end

    UI --> API
    API --> Core
    Core --> Workers
    Core --> AI
    Workers --> Storage
    AI --> Storage
    AI --> ToolRouter
    AI --> VaultRAG
    VaultRAG --> Knowledge
    ToolRouter --> Workers
```

## Module Dependency Graph

```
app/main.py
├── api/ (routers)
│   ├── auth/ → storage/models, auth/scope
│   ├── targets/ → storage/, auth/
│   ├── scans/ → scanners/, fuzzers/, browser/, ai/
│   ├── findings/ → storage/
│   ├── reports/ → reports/
│   └── ai/ → ai/
├── scanners/crawler.py → browser/, payloads/
├── scanners/secrets.py → payloads/patterns
├── scanners/http_client.py → auth/scope, auth/rate_limiter
├── scanners/js_analyzer.py
├── fuzzers/engine.py → payloads/, scanners/baseline
├── browser/playwright_engine.py
├── ai/orchestrator.py → agents/*, memory/, tools/
├── reports/generator.py → storage/
└── auth/scope.py (enforced everywhere)
```

## Folder Structure

```
WEBAUDIT/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── config.py
│   │   ├── logging_config.py
│   │   ├── agents/
│   │   ├── scanners/
│   │   ├── fuzzers/
│   │   ├── browser/
│   │   ├── payloads/
│   │   ├── reports/
│   │   ├── ai/
│   │   ├── knowledge/     # rag.py, phase_playbooks, finding_checklist, manual_playbooks
│   │   ├── auth/
│   │   ├── storage/
│   │   └── api/
│   ├── alembic/
│   ├── tests/
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/app/
│   ├── src/components/
│   └── src/lib/
├── docker-compose.yml
├── docs/
└── README.md
```

## Database Schema

### targets
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | Target identifier |
| domain | VARCHAR | Allowlisted domain |
| base_url | VARCHAR | Base URL |
| scope_patterns | JSON | Path patterns in scope |
| authorized | BOOLEAN | Authorization flag |
| authorization_text | TEXT | Signed acknowledgement |
| authorized_at | TIMESTAMP | When authorized |
| safe_mode | BOOLEAN | Reduced aggression |
| manual_approval | BOOLEAN | Require approval per action |
| rate_limit_rps | FLOAT | Requests per second |
| created_at | TIMESTAMP | |

### scans
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| target_id | UUID FK | |
| status | ENUM | pending/running/paused/completed/stopped/error |
| phases | JSON | Phase progress |
| config | JSON | Scan configuration |
| started_at | TIMESTAMP | |
| completed_at | TIMESTAMP | |
| emergency_stopped | BOOLEAN | |
| progress_percent | FLOAT | Overall progress |
| current_phase | VARCHAR | Active phase |
| error_message | TEXT nullable | Transport or pipeline error |

### endpoints
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| scan_id | UUID FK | |
| url | TEXT | |
| method | VARCHAR | |
| content_type | VARCHAR | |
| parameters | JSON | |
| forms | JSON | |
| discovered_via | VARCHAR | |

### findings
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| scan_id | UUID FK | |
| endpoint_id | UUID FK nullable | |
| title | VARCHAR | |
| severity | ENUM | info/low/medium/high/critical |
| category | VARCHAR | XSS, SQLi, etc. |
| cvss_score | FLOAT | |
| description | TEXT | |
| evidence | JSON | |
| reproduction_steps | JSON | |
| false_positive | BOOLEAN | |
| ai_analysis | TEXT | |
| created_at | TIMESTAMP | |

### http_transactions
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| scan_id | UUID FK | |
| request_method | VARCHAR | |
| request_url | TEXT | |
| request_headers | JSON | |
| request_body | TEXT | |
| response_status | INT | |
| response_headers | JSON | |
| response_body | TEXT | |
| payload_used | VARCHAR | |
| timing_ms | FLOAT | |

### screenshots
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| scan_id | UUID FK | |
| finding_id | UUID FK nullable | |
| file_path | VARCHAR | |
| caption | VARCHAR | |

### ai_notes
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| scan_id | UUID FK | |
| agent_type | VARCHAR | |
| content | TEXT | |
| metadata | JSON | |
| created_at | TIMESTAMP | |

### audit_logs
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| action | VARCHAR | |
| actor | VARCHAR | |
| target_id | UUID nullable | |
| details | JSON | |
| created_at | TIMESTAMP | |

### scan_events
| Column | Type | Description |
|--------|------|-------------|
| id | UUID PK | |
| scan_id | UUID FK | |
| phase | VARCHAR | Phase name |
| level | VARCHAR | info / warn / error |
| message | TEXT | Human-readable event |
| metadata | JSON | Optional structured data |
| created_at | TIMESTAMP | |

## Active Exploit & Credential Spray

Phase: `active_exploit` (requires `enable_active: true` in scan config).

```mermaid
flowchart LR
    Crawl[Crawl endpoints] --> Enum[username_enumerator]
    Enum --> Merge[Merge discovered + file logins]
    Files[user.txt + passwords.txt] --> Merge
    Merge --> Pairs[wordlists.build_credential_pairs]
    Pairs --> Spray[login_attacker.attack_login_forms]
    Forms[Login / admin / wp-login forms] --> Spray
    Spray --> Findings[weak-credentials / username-enum]
```

| Module | Role |
|--------|------|
| `username_enumerator.py` | WP REST, `?author=N`, `/author/` links, blog pages, FIO variants |
| `wordlists.py` | Load local files, cartesian product with caps |
| `login_attacker.py` | Baseline failed login, spray, success detection |
| `active_exploit.py` | DB panels, login spray, SQLi active, file upload |

Settings: `CREDENTIAL_USERNAMES_PATH`, `CREDENTIAL_PASSWORDS_PATH`, `CREDENTIAL_MAX_*` in `config.py`. Details: [CREDENTIAL_SPRAY.md](CREDENTIAL_SPRAY.md).

## Red Team Module (embedded)

- Router: `backend/app/api/routers/red_team.py` → package `red/webaudit_red/`
- UI: `frontend/src/app/red/page.tsx`
- **Autonomous Phase A:** `AutonomousEngagementLoop` — WEBAUDIT scan via HTTP bridge, poll, rule follow-ups, transcript report
- **Interactive agent:** `RedAgentLoop` — LLM + sandbox tools
- Authorization gate: `RED_REQUIRE_AUTHORIZATION` (default **false**). Guide: [RED_TEAM.md](RED_TEAM.md).

Built-in pairs used only when wordlist paths are unset. `safe_mode` reduces max attempts and delays.

## Manual follow-up (finding verification)

After a finding is stored, operators can request structured manual verification steps without re-running the scan.

```mermaid
flowchart LR
    Finding[Finding + evidence] --> Resolve[resolve_playbook_key]
    Resolve --> Playbook[manual_playbooks.PLAYBOOKS]
    Playbook --> Steps[concrete_steps up to 16]
    Finding --> Checklist[finding_checklist + web_checklist.json]
    Steps --> API[GET /findings/id/manual-followup]
    Checklist --> API
    API --> UI[FindingManualFollowupSection]
    API --> PDF[pdf_builder manual follow-up section]
```

| Module | Role |
|--------|------|
| `manual_playbooks.py` | Category playbooks: payloads, expected signals, CLI (`curl`, `sqlmap`, `dalfox`, `ffuf`, `jwt_tool`, …) |
| `manual_followup.py` | Glue: repeat scan attempt, baseline control, dedupe, dispatch playbook |
| `finding_checklist.py` | METHODOLOGY sections + `summary` / `methodology_summary` |
| `finding_guidance.json` | RU impact/remediation (separate from concrete steps) |

Playbooks cover fuzz categories (`sqli`, `xss`, `lfi`, `ssrf`, …) and scanner findings (`cors`, `jwt`, `env-exposure`, `weak-credentials`, `cache-misconfiguration`, …). Steps are derived from `finding.evidence` (URL, parameter, payload, anomalies).

## Methodology Phases

Configured via `scan.config.methodology_phases` (list of phase ids). Defined in `backend/app/api/methodology.py` — 24 phases including recon, crawl, directory_discovery, waf_detect, injection, secrets, fuzz_verify, browser, report. Empty or omitted = all phases.

## API Routes

| Method | Path | Description |
|--------|------|-------------|
| GET | /api/v1/health | Health check |
| GET | /api/v1/auth/banner | Authorization banner text |
| POST | /api/v1/auth/acknowledge/{target_id} | Record authorization |
| GET | /api/v1/targets | List targets |
| POST | /api/v1/targets | Create target (allowlist) |
| GET | /api/v1/targets/{id} | Get target |
| DELETE | /api/v1/targets/{id} | Remove target |
| GET | /api/v1/scans/options | Scan options + methodology phase list |
| POST | /api/v1/scans/quick | Quick scan |
| POST | /api/v1/scans | Start scan |
| GET | /api/v1/scans | List scans |
| GET | /api/v1/scans/{id} | Scan detail + progress |
| POST | /api/v1/scans/{id}/stop | Emergency stop |
| POST | /api/v1/scans/{id}/pause | Pause scan |
| POST | /api/v1/scans/{id}/resume | Resume scan |
| POST | /api/v1/scans/{id}/approve | Manual approval |
| GET | /api/v1/scans/{id}/endpoints | Discovered endpoints |
| GET | /api/v1/scans/{id}/findings | Findings |
| GET | /api/v1/scans/{id}/events | Live scan activity feed |
| POST | /api/v1/scans/{id}/events/{event_id}/explain | RAG + LLM explain (saves `detail.ai_explanation`) |
| GET | /api/v1/scans/{id}/session-context | Multi-role session map |
| GET | /api/v1/scans/{id}/transactions | HTTP history |
| POST | /api/v1/scans/{id}/credentials | Credential test (approval) |
| GET | /api/v1/scans/{id}/reports/{format} | html / md / json / pdf / sarif |
| GET | /api/v1/scans/{id}/reports/{format}/download | File download (PDF includes AI notes) |
| POST | /api/v1/red/engagements/autonomous | Red: autonomous engagement (embedded) |
| GET | /api/v1/findings | Global findings (filters) |
| GET | /api/v1/findings/{id} | Finding detail |
| GET | /api/v1/findings/{id}/manual-followup | Concrete verification steps + METHODOLOGY checklist + guidance (RU) |
| GET | /api/v1/ai/health | AI provider readiness (?probe=true) |
| GET | /api/v1/ai/scans/{id}/notes | AI agent notes |
| GET | /api/v1/ai/scans/{id}/analyze/status | AI job status |
| POST | /api/v1/ai/scans/{id}/analyze | Start AI analysis (background) |
| POST | /api/v1/ai/scans/{id}/analyze/sync | Sync AI (tests) |

## Development Roadmap

### Phase 1 — Foundation ✅
- Project structure, config, logging
- Database models + Alembic migrations
- Scope enforcement + audit logging

### Phase 2 — Core Scanning
- Web crawler (robots, sitemap, forms, APIs)
- Playwright browser automation
- Baseline HTTP client with throttling

### Phase 3 — Fuzzing & Discovery
- Payload engines (XSS, SQLi, SSRF, etc.)
- Secret discovery scanner
- JavaScript analyzer

### Phase 4 — AI Layer
- OpenAI + Ollama abstraction
- Agent orchestration (planner, recon, vuln, report)
- Memory/context engine

### Phase 5 — Frontend
- Dashboard, scan console, findings table
- Request/response viewer, AI panel

### Phase 6 — Ops
- Docker compose, tests, documentation

## Security Controls

1. **Domain allowlist only** — requests blocked outside scope
2. **No shell execution** — sandboxed tool router
3. **Rate limiting** — per-target RPS caps
4. **Safe mode** — fewer fuzz payloads and fewer credential attempts (30 vs 800 per form)
5. **Manual approval** — `POST .../credentials` API requires explicit approval (automatic active-phase spray uses configured wordlists only)
6. **Emergency stop** — global scan halt flag in Redis/DB
7. **Audit logging** — all sensitive actions logged
8. **No stolen credential DBs** — user wordlists only
9. **Transport fail-closed** — preflight errors stop the scan instead of producing unsupported security conclusions
