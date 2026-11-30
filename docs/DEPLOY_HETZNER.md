# Деплой WEBAUDIT на Hetzner

Чеклист для VPS (Ubuntu 22.04/24.04). WEBAUDIT — долгие сканы и опционально тяжёлая Ollama; **VPS с 8+ GB RAM** для API+UI, **отдельная машина или 16–32 GB** если Ollama 30B на том же хосте.

---

## Coolify (рекомендуется на Hetzner)

Монорепо = **Docker Compose**, не Nixpacks и не «один Port 3000».

### В Coolify UI

1. **Projects** → ваш проект → **+ New** → **Docker Compose** (не Application/Nixpacks).
2. Source: `https://github.com/SjPn/WebAudit`, branch `main`.
3. Compose file: **`docker-compose.coolify.yml`**.
4. Domains: FQDN **только на `gateway`**. У `frontend` / `backend` — пусто.
5. Environment:

```env
SECRET_KEY=<openssl rand -hex 32>
POSTGRES_PASSWORD=<длинный пароль>
AI_PROVIDER=none
CORS_ORIGINS=*
```

6. Deploy. Check: `https://ВАШ_ДОМЕН/api/v1/health` → `{"status":"healthy",...}`.

**Важно:** в compose **нет** `ports: "80:80"` — порт 80 на хосте занимает Coolify proxy. Gateway только `expose: 80`.

### Локально проверено (docker compose -p wa_cfy_test)

- `GET gateway/api/v1/health` → healthy  
- `POST /scans/readiness` → 200  
- `POST /scans/quick` → scan created  
- UI `/` → 200  

### Если снова ошибка

1. Logs → **backend**. Раньше `CORS_ORIGINS=*` ронял pydantic — исправлено (`NoDecode`).
2. Меняли `POSTGRES_PASSWORD` — удалите volume `*webaudit-pg*` и Redeploy.
3. Домен должен быть на **gateway**.

### Чего не делать на экране Nixpacks

- Build Pack **Nixpacks** + Port **3000** — сломает сборку (два приложения: FastAPI + Next).
- Base Directory `/` с Nixpacks тоже не подходит.

### После деплоя

- UI **без логина** — ограничьте доступ (Coolify Basic Auth / Cloudflare Access / VPN).
- Ollama / Kali sandbox на Coolify по умолчанию **выкл.** (`AI_PROVIDER=none`, `INFRA_SANDBOX_ENABLED=false`).
- Wordlists уже в образе/`data`; RAG опционально позже.

---

## Архитектура (минимум)

```
[Internet] → Caddy/Nginx (TLS) → Next.js :4000
                              → FastAPI :8000
                              → Ollama :11434 (опционально, лучше localhost-only)
         SQLite или PostgreSQL
         тома: data/, reports/, wordlists/
```

Red team sandbox (`docker-compose.red.yml`) — опционально, отдельный compose.

---

## Что подготовить

| Компонент | Зачем |
|-----------|--------|
| **VPS** | CX32+ (4 vCPU, 8 GB) без 30B Ollama; CCX/32 GB+ с Ollama на сервере |
| **Домен + DNS** | A-запись на IP |
| **TLS** | Caddy или certbot + nginx |
| **PostgreSQL** (prod) | Вместо SQLite при нескольких воркерах |
| **Тома** | `data/wordlists`, `data/knowledge`, `data/reports`, `data/har` |
| **Секреты** | `.env` на сервере (не в Git): `SECRET_KEY`, `DATABASE_URL`, `CORS_ORIGINS` |
| **Firewall** | 80/443 открыты; 8000/11434 только localhost или VPN |
| **sync knowledge** | Один раз: Vault path на сервере **или** закоммиченные wordlists + `rag_index.json` |

---

## Переменные окружения (prod)

```env
DEBUG=false
SECRET_KEY=<openssl rand -hex 32>
DATABASE_URL=postgresql+asyncpg://webaudit:***@localhost:5432/webaudit
AI_PROVIDER=ollama
OLLAMA_BASE_URL=http://127.0.0.1:11434
OLLAMA_MODEL=qwen2.5-coder:7b
OLLAMA_RAG_MODEL=qwen2.5-coder:7b
OLLAMA_MAX_FINDINGS=3
CORS_ORIGINS=["https://audit.example.com"]
NEXT_PUBLIC_API_URL=https://audit.example.com
WORDLISTS_DIR=/opt/webaudit/data/wordlists
RAG_INDEX_PATH=/opt/webaudit/data/knowledge/rag_index.json
REPORTS_DIR=/opt/webaudit/data/reports
```

На проде **лучше 7B**, не 30B — меньше OOM на VPS.

---

## Шаги развёртывания

1. **Клонировать** репозиторий на сервер.
2. **Python 3.11+**, venv, `pip install -r backend/requirements.txt`.
3. **Node 20+**, `cd frontend && npm ci && npm run build`.
4. **PostgreSQL**: создать БД, прогнать `alembic upgrade` или первый старт API (`init_db`).
5. **Systemd** — два unit: `webaudit-api` (uvicorn), `webaudit-ui` (`next start -p 4000`).
6. **Ollama** (если на сервере): `curl -fsSL https://ollama.com/install.sh | sh`, `ollama pull qwen2.5-coder:7b`.
7. **Reverse proxy** — проксировать `/api` → :8000, остальное → :4000.
8. **Лимиты**: `MAX_FUZZ_PAYLOADS_PER_PARAM`, rate limit target, не открывать сканер в интернет без auth (см. ниже).

---

## Безопасность на VPS

- Сейчас UI **без логина** — для Hetzner обязательно: VPN, Basic Auth на nginx, или добавить auth (roadmap).
- Только **authorized testing** — scope и rate limit уже в движке.
- Не коммитить `.env`, `user.txt`, `passwords.txt`, HAR, PDF отчёты.
- Бэкапы: PostgreSQL + том `data/reports` по расписанию.

---

## Docker (альтернатива)

Использовать `docker-compose.yml` из репо + override:

- Сервисы: `api`, `frontend`, `db` (postgres), опционально `ollama`.
- Примонтировать volumes для `data/` и reports.
- Не публиковать Ollama наружу.

---

## Мониторинг

- Health: `GET /api/v1/ai/health`, uptime на uvicorn.
- Диск: отчёты и HAR растут — периодически чистить или API delete report/scan.
- RAM: при OOM Ollama — уменьшить модель или вынести Ollama на GPU-бокс.

---

## Что не стоит на Hetzner без доработки

- Десятки параллельных full-сканов на одном SQLite.
- Ollama 30B на 8 GB VPS.
- Публичный доступ без аутентификации.

См. также [USER_GUIDE.md](USER_GUIDE.md), [PROJECT_STATE.md](PROJECT_STATE.md).
