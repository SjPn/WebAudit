# WEBAUDIT Troubleshooting

## UI: «Нет связи с http://127.0.0.1:8000» / health ERR_CONNECTION_REFUSED

**Частые причины (простые):**

1. **Uvicorn завис на `--reload`** — в консоли есть `Reloading...`, но нет второго `Application startup complete`. Порт занят, HTTP не отвечает.
2. **Несколько uvicorn на :8000** — запущены 2–3 терминала с API.
3. **`NEXT_PUBLIC_API_URL` не совпадает с портом**, на котором реально слушает API.

**Быстрое решение:**

```powershell
# из корня репозитория
powershell -File scripts\restart-api.ps1
```

Скрипт остановит процессы `uvicorn`, поднимет API на **8000** или **8001** и подскажет строку для `frontend/.env.local`.

Вручную:

```powershell
# закройте все терминалы с uvicorn, затем:
Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
  Where-Object { $_.CommandLine -match 'uvicorn' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force }

cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Без `--reload`, если снова зависает на Reloading.

Проверка: [http://127.0.0.1:8000/api/v1/health](http://127.0.0.1:8000/api/v1/health) → `{"status":"healthy",...}`.

После смены порта перезапустите **frontend** (`npm run dev`) — `NEXT_PUBLIC_*` читается при старте.

## Target: `CERTIFICATE_VERIFY_FAILED` / неполное покрытие

По умолчанию backend проверяет TLS-сертификат цели. Если цепочка сертификатов на сайте неполная, в Live появится **Target preflight failed**, а скан завершится со статусом `error`. Это защищает от отчёта «secure», когда HTTP-запросы фактически не выполнялись.

Рекомендуемое решение — исправить цепочку сертификатов на целевом сервере. Для тестирования цели, на которую у вас есть разрешение, можно временно отключить проверку в локальном `.env`:

```env
HTTP_VERIFY_TLS=false
```

После изменения перезапустите backend. Не отключайте проверку глобально без необходимости: результаты TLS-проверок при таком режиме нельзя считать доверенными.

## Finding: `OOB server unavailable`

Это диагностическое сообщение: внешний Interactsh/OAST-сервис недоступен, поэтому blind SSRF/XSS-проверка пропущена. Оно отображается в **Live** как `inconclusive`, не сохраняется в списке уязвимостей и не должно иметь CVSS.

Проверьте `OOB_SERVERS`, доступ в интернет и повторите скан после восстановления сервиса. Отсутствие OOB-сервиса не означает наличие уязвимости.

## `0 findings`, но скан выглядит пустым

Сначала проверьте покрытие: `pages_visited`, `endpoints_discovered`, `forms_found`, количество проверенных путей и `endpoints_tested` в fuzz. Нулевые findings при нулевых endpoints означают «нечего было проверять», а не подтверждённую безопасность.

## Ollama / AI analysis

### Symptom: `500 Internal Server Error` for `http://localhost:11434/api/chat`

**Cause:** Model too large for available RAM/VRAM, or Ollama crashed while loading the model.

**Fix:**

1. Restart Ollama: `ollama serve`
2. Use a smaller model in `.env`:
   ```env
   OLLAMA_MODEL=llama3.2
   ```
   or:
   ```powershell
   ollama pull qwen2.5-coder:7b
   ```
   ```env
   OLLAMA_MODEL=qwen2.5-coder:7b
   ```
3. Lower findings sent to LLM: `OLLAMA_MAX_FINDINGS=4`
4. Restart the **backend** after `.env` changes
5. Verify:
   ```powershell
   curl.exe http://localhost:11434/api/tags
   curl.exe http://localhost:8000/api/v1/ai/health
   ```

### Symptom: Ollama not reachable / connection refused

Ollama may have crashed during a previous request. Restart `ollama serve` and retry.

### Symptom: AI starts but fails in the AI tab

Check `GET /api/v1/ai/scans/{scan_id}/analyze/status` — `error` field contains the backend message. Common: timeout, OOM, model not pulled.

### Qwen3 models

WEBAUDIT sets `think: false` for models with `qwen3` in the name. Without this, some Ollama versions hang or error.

### Operator uses `qwen3-coder:30b` for everything

Set both in `.env`:

```env
OLLAMA_MODEL=qwen3-coder:30b
OLLAMA_RAG_MODEL=qwen3-coder:30b
OLLAMA_MAX_FINDINGS=3
```

Long AI analysis or **Explain** on many events can be slow or OOM. Restart Ollama if `/api/chat` returns 500.

---

## Vault / RAG / wordlists

### Symptom: sqli.txt tiny after “sync”

You ran **only** `import_vault_wordlists.py`. Vault tables are small; SecLists merge was skipped.

**Fix:** full sync:

```powershell
powershell -File backend\scripts\sync_all_knowledge.ps1
```

### Symptom: Explain or AI says “no Vault context”

1. `RAG_ENABLED=true`
2. Index exists: `data/knowledge/rag_index.json` (`chunk_count` > 0)
3. Rebuild: `python backend/scripts/build_vault_rag_index.py --vault "E:/Other/PenTest/Vault"`
4. Restart backend

### Symptom: Live has no “Цель фазы” card

Phase playbooks attach on **phase start** events (`event_type=phase`). Old scans before deploy won’t have `vault_playbook` in stored events.

---

## Frontend cannot reach API

1. Backend running on port **8000**?
2. `.env`: `NEXT_PUBLIC_API_URL=http://localhost:8000`
3. CORS: add your UI origin (e.g. `http://127.0.0.1:5173`) to `CORS_ORIGINS` or enable `CORS_ALLOW_LOCALHOST_REGEX=true`

---

## Port conflicts (Windows)

| Port | Typical use |
|------|-------------|
| 8000 | WEBAUDIT API |
| 4000 | Frontend default (`npm run dev`) |
| 5173 | Vite-style port (if you start Next on 5173 manually) |
| 11434 | Ollama |

Hyper-V sometimes reserves port **4000** (range 3975–4074). Use:

```powershell
cd frontend
npm run dev:3000
```

Add `http://127.0.0.1:3000` to `CORS_ORIGINS` if regex is disabled.

---

## Credential spray not using my wordlists

1. Set in `.env` (paths must exist on the machine running the backend):
   ```env
   CREDENTIAL_USERNAMES_PATH=../data/wordlists/user.txt
   CREDENTIAL_PASSWORDS_PATH=../data/wordlists/passwords.txt
   ```
2. Restart **uvicorn** after `.env` changes.
3. Scan must have **active exploit** enabled (`modules.active` / `enable_active: true`).
4. Check finding **Login spray completed** — evidence should show `spray_mode: wordlist_cartesian` and `wordlist_users` / `wordlist_passwords` counts.
5. If paths missing → built-in pairs only (`spray_mode: builtin`).

See [CREDENTIAL_SPRAY.md](CREDENTIAL_SPRAY.md).

---

## PDF missing AI section

PDF is regenerated on each download. Run **AI analysis** first, then download PDF again. Report includes all `AINote` rows and per-finding `ai_analysis`.

## PDF export fails

Install ReportLab in the backend venv:

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
pip install reportlab
```

---

## Playwright / browser phase errors

```powershell
cd backend
playwright install chromium
```

---

## Database locked (SQLite)

Only one writer at a time. Stop duplicate backend instances or switch to PostgreSQL for production.

---

## Useful endpoints

| Endpoint | Purpose |
|----------|---------|
| `GET /api/v1/health` | API alive |
| `GET /api/v1/ai/health` | Ollama / AI provider ready |
| `GET /docs` | Swagger UI |
