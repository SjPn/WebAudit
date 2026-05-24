# Integration matrix: Xalgorix · CyberStrike · CAI → WEBAUDIT

> **Last updated:** 2026-05-18  
> Companion: [COMPARISON_CYBERSTRIKE_CAI.md](./COMPARISON_CYBERSTRIKE_CAI.md) · [PROJECT_STATE.md](./PROJECT_STATE.md)

## Three reference repositories

| Repo | Role | What we took |
|------|------|----------------|
| **[Xalgorix](https://github.com/Xalgorix/Xalgorix)** (methodology) | Structured web pentest phases, recon, dir discovery | 24-phase methodology, WAF-aware presets, recon/dir modules |
| **[CyberStrike](https://github.com/CyberStrikeus/CyberStrike)** | AI red-team + HackBrowser proxy testers | OOB blind SSRF/XSS, HAR seeding, cross-role IDOR, SARIF, Nuclei phase, session context |
| **[CAI](https://github.com/SjPn/cai)** | Python agent framework | ReAct retester, guardrails, tool router, business-logic/race probes, OpenAI-compatible LLM URL |

**WEBAUDIT-Red** (variant C) combines CAI-style agent loop + CyberStrike-style sandbox tools without merging into the safe DAST product.

---

## Implemented in WEBAUDIT (main)

| Feature | Source | Backend | API | Frontend |
|---------|--------|---------|-----|----------|
| OOB (Interactsh) | CyberStrike | `oob/client.py`, `scanners/oob_scanner.py` | methodology `oob` | phase in Advanced |
| HAR import | CyberStrike | `har/parser.py` | `POST /scans/{id}/har` | Scan extras panel |
| Cross-role IDOR | CyberStrike + CAI BOLA | `scanners/idor_cross_role.py` | `auth_roles` on quick scan | Second role in New scan |
| Session context | CyberStrike HackBrowser | `scanners/session_context.py` | `GET /scans/{id}/session-context` | Scan extras panel |
| SARIF export | Industry / CI | `reports/sarif_builder.py` | `reports/sarif/download` | SARIF button on scan |
| Nuclei phase | CyberStrike + Xalgorix | `scanners/nuclei_runner.py` | methodology `nuclei` | phase in Advanced |
| WebSocket security test | CyberStrike | `scanners/websocket_tester.py` | in `security_suite` | — |
| CMS / auth bypass / business logic | CyberStrike proxy | `cms_probe`, `auth_bypass`, `business_logic` | modules | modules tab |
| MITRE / OWASP / dedup | CyberStrike | `security/taxonomy.py`, `dedup.py` | finding fields | finding detail |
| AI retester + guardrails | CAI | `agents/retester.py`, `ai/guardrails.py` | AI routes | AI tab |

---

## Implemented in WEBAUDIT-Red

| Feature | Source | Location |
|---------|--------|----------|
| ReAct agent loop | CAI | `red/webaudit_red/agent/loop.py` |
| Kali sandbox exec | CAI `LinuxCmd` (sandboxed) | `tools/sandbox.py` |
| WEBAUDIT bridge | — | `tools/webaudit_bridge.py` |
| nmap / nuclei / ffuf | CyberStrike skills | `tools/recon_wrappers.py` |
| MCP stdio client | CyberStrike MCP | `mcp/client.py`, `mcp/manager.py` |
| HAR summary + import | CyberStrike | `tools/har_ingest.py`, agent tools |
| FastAPI + UI | — | `api.py`, `frontend/src/app/red` |

---

## Explicitly not ported

| Item | Reason |
|------|--------|
| CyberStrike 7300+ skills / Bolt fleet | Out of scope; use Nuclei + our scanners |
| HackBrowser full proxy UI | Replaced by HAR upload + httpx crawl |
| CAI host `LinuxCmd` | WEBAUDIT has no shell; Red uses Docker sandbox only |
| CAI 300+ LLM via LiteLLM | We use OpenAI + Ollama + `OPENAI_BASE_URL` |

---

## Configuration

```env
ENABLE_OOB_DEFAULT=true
ENABLE_NUCLEI_DEFAULT=false
OOB_SERVERS=https://oast.pro,https://oast.live
NEXT_PUBLIC_RED_API_URL=http://localhost:8100
```

Red stack: `docker compose -f docker-compose.red.yml up`
