# Comparison: CyberStrike & CAI vs WEBAUDIT

> **Sources:** [CyberStrike](https://github.com/CyberStrikeus/CyberStrike) · [CAI](https://github.com/SjPn/cai) (fork of aliasrobotics/cai)  
> **Last updated:** 2026-05-18

## Executive summary

| Project | Type | WEBAUDIT alignment |
|---------|------|-------------------|
| **CyberStrike** | Node/TUI AI red-team agent + HackBrowser + MCP + Bolt | Patterns adopted: 3-gate verification, session roles, proxy-style testers, MITRE/OWASP tags, dedup |
| **CAI** | Python agent framework (tools, guardrails, ReAct) | Patterns adopted: retester agent, tool router wiring, prompt guardrails, race/business-logic probes, OpenAI-compatible base URL |
| **WEBAUDIT** | FastAPI scan engine + Next.js dashboard | Local-first **authorized web DAST** with deterministic scanners + optional LLM post-analysis |

We do **not** port CyberStrike’s 7,300 skills, MCP Bolt fleet, or CAI’s shell/`LinuxCmd` tools — WEBAUDIT stays sandboxed (no arbitrary command execution).

---

## Feature matrix

| Capability | CyberStrike | CAI | WEBAUDIT (after integration) |
|------------|-------------|-----|------------------------------|
| Autonomous web crawl | Via agents/tools | Via tools | ✅ `crawler.py` |
| OWASP WSTG methodology | ✅ 120+ cases | Via agents | ✅ 24 methodology phases |
| IDOR / BOLA | ✅ Proxy tester | Via agents | ✅ `idor_checker.py` |
| Auth bypass (vertical) | ✅ Proxy tester | Via agents | ✅ `auth_bypass.py` |
| Mass assignment | ✅ Proxy tester | Via agents | ✅ `jwt_checker.py` + business logic |
| Injection (SQLi/XSS/…) | ✅ Proxy tester | Via tools | ✅ `fuzzers/engine.py` |
| Business logic / race | ✅ Proxy tester | ✅ PoC (PortSwigger) | ✅ `business_logic.py` |
| SSRF | ✅ Proxy tester | Via agents | ✅ fuzz + `ssrf_extended.py` |
| File attacks | ✅ Proxy tester | Via agents | ✅ `file_upload.py` |
| 3-gate confirmation | ✅ Baseline→attack→compare | Partial | ✅ `verifier.py` + evidence `gate` |
| Session / multi-role map | ✅ HackBrowser | — | ✅ `session_context.py` + API |
| CMS probes | Via skills | — | ✅ `cms_probe.py` |
| WebSocket discovery | Via skills | — | ✅ `websocket_discovery.py` |
| MITRE ATT&CK tags | ✅ Skills | — | ✅ `security/taxonomy.py` |
| Finding dedup | ✅ Per session | — | ✅ `security/dedup.py` |
| Specialized AI agents | 13+ | Many | ✅ planner, recon, vuln, report, **retester** |
| AI tool use (sandboxed) | MCP + built-ins | ✅ Tools | ✅ `ToolRouter` + scan handlers |
| Prompt injection guard | Context guard | ✅ Guardrails | ✅ `ai/guardrails.py` |
| Multi LLM providers | 15+ | 300+ (LiteLLM) | OpenAI, Ollama, **custom base URL** |
| Built-in browser capture | ✅ HackBrowser | — | ✅ Playwright (optional) |
| Remote tool execution (Bolt) | ✅ | — | ❌ Out of scope (security) |
| Shell / nmap / metasploit | ✅ MCP | ✅ LinuxCmd | ✅ Kali sandbox (`infra` module, AI `sandbox_exec`) |
| Mobile / cloud / AD agents | ✅ | Extensions | ✅ Playbooks + finding hints (`infra_playbooks.json`, Vault import) |
| TUI / CLI chat | ✅ | ✅ `cai` | ❌ Web UI |
| PDF/HTML reports | Via agents | Via agents | ✅ Built-in |

---

## Implemented in this pass

### Backend scanners
- `cms_probe.py` — WordPress/Drupal/Joomla fingerprint + risky paths
- `websocket_discovery.py` — `ws://` / `wss://` / Socket.io in pages
- `auth_bypass.py` — admin path access with current session
- `business_logic.py` — parameter tampering + parallel POST race probe
- `session_context.py` — multi-role reachability map

### Security / AI
- `security/taxonomy.py` — MITRE + OWASP on every finding
- `security/dedup.py` — suppress duplicate endpoint+vector findings
- `ai/guardrails.py` — filter dangerous scan instructions
- `agents/retester.py` — LLM validation of critical/high findings
- `ai/tool_handlers.py` — wire ToolRouter to scan DB
- `OPENAI_BASE_URL` — OpenRouter / Azure compatible endpoint

### API
- `GET /api/v1/scans/{id}/session-context`
- `auth_roles` on quick scan payload
- `auth_bypass` logic threat type

### Frontend
- `/targets` page + nav link
- `AuthorizationBanner` in layout
- MITRE / OWASP badges on finding detail

---

## Still out of scope (by design)

| Item | Reason |
|------|--------|
| CyberStrike skill library (7300+) | Different product; use MCP externally if needed |
| Bolt remote Kali workers | Requires infra + shell; conflicts with sandbox |
| CAI `LinuxCmd` / SSH tools | No shell execution in WEBAUDIT |
| 13 domain agents (mobile, cloud, AD) | WEBAUDIT targets web apps only |
| Real-time AI-driven exploit chains | We use deterministic scanners + optional post-scan LLM |
| Phoenix tracing | Optional future work |

---

## Recommended usage

1. **Quick scan** with methodology phases including `cms`, `websocket`, `business_logic`.
2. **Multi-role:** pass `auth_roles` in quick scan JSON for session context.
3. **AI analysis:** run after scan; retester validates top findings.
4. **Ollama:** use 7B–8B models (`OLLAMA_MODEL=llama3.2`).

See [PROJECT_STATE.md](PROJECT_STATE.md) and [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
