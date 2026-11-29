# WEBAUDIT-Red (Variant C)

**Red team module** embedded in main WEBAUDIT API (`/api/v1/red/*`, UI `/red`). Standalone `:8100` CLI remains optional. Kali **sandbox** is optional Docker.

> **Когда нужен Docker:** только для shell/nmap/metasploit (модуль **infra**, пресет Red, панель Kali, вкладка Red). Обычный web-скан и **credential_brute** — без Docker. См. [docs/INFRA_DOCKER.md](../docs/INFRA_DOCKER.md).

> Read [DISCLAIMER.md](DISCLAIMER.md) before use.

## Architecture

```
┌─────────────────┐     docker exec      ┌──────────────────┐
│  red-agent      │ ───────────────────► │  red-sandbox     │
│  :8100 API/CLI  │   nmap,nuclei,ffuf   │  (Kali rolling)  │
│  ReAct + LLM    │                      └──────────────────┘
└────────┬────────┘
         │ HTTP quick scan
         ▼
┌─────────────────┐
│  WEBAUDIT :8000 │  ← main product (optional)
│  safe DAST      │
└─────────────────┘
```

## Quick start (Docker)

```powershell
# 1. Authorization file (edit with your real statement)
copy red\authorization.txt.example red\authorization.txt

# 2. Set API key in .env or environment
$env:RED_OPENAI_API_KEY = "sk-..."

# 3. Start Red stack
docker compose -f docker-compose.red.yml up --build

# 4. Start engagement
curl -X POST http://localhost:8100/engagements `
  -H "Content-Type: application/json" `
  -d '{"target":"https://your-authorized-target.example","objective":"Web pentest with recon and WEBAUDIT scan"}'

# 5. Poll status
curl http://localhost:8100/engagements/<id>
```

## Local dev (without Docker sandbox)

```powershell
cd red
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:RED_REQUIRE_AUTHORIZATION = "false"
python -m webaudit_red.cli run -t https://example.com --auth-text "I have written authorization to test example.com for security research purposes only."
```

Sandbox tools will fail until `webaudit-red-sandbox` container is running.

## CLI

```powershell
python -m webaudit_red.cli serve          # API :8100
python -m webaudit_red.cli run -t URL     # foreground engagement
python -m webaudit_red.cli disclaimer
```

## Tools available to the agent

| Tool | Description |
|------|-------------|
| `webaudit_scan` | Starts main WEBAUDIT quick scan |
| `sandbox_exec` | Arbitrary command in Kali (policy-blocked dangerous patterns) |
| `nmap_scan` | Nmap in sandbox |
| `nuclei_scan` | Nuclei in sandbox |
| `ffuf_dirs` | Directory fuzz |
| `mcp_tool` | Hook for MCP servers (`RED_MCP_ENABLED`) |

## API

| Method | Path |
|--------|------|
| GET | `/health` |
| GET | `/disclaimer` |
| POST | `/engagements` |
| GET | `/engagements` |
| GET | `/engagements/{id}` |
| GET | `/mcp/servers` |

## vs WEBAUDIT main

| | WEBAUDIT | WEBAUDIT-Red |
|---|----------|--------------|
| Shell / nmap | No | Yes (sandbox) |
| Deterministic pipeline | Yes | Via bridge |
| AI in hot path | Post-scan | Full loop |
| Default port | 8000 | 8100 |

## Roadmap

- [ ] Full MCP stdio client (nuclei, subfinder servers)
- [ ] HackBrowser-style HAR ingest
- [ ] Red Web UI
- [ ] Bolt-style remote workers (optional profile)
