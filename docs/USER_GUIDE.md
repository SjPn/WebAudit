# WEBAUDIT — руководство для начинающего

Краткая инструкция: как запустить скан, что он проверяет, где участвует Ollama, и куда смотреть результаты.

---

## 1. Быстрый старт

### Запуск (локально)

```powershell
# Терминал 1 — API
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --host 0.0.0.0 --port 8000

# Терминал 2 — интерфейс
cd frontend
npm run dev
# если порт 4000 занят: npm run dev:3000
```

Откройте UI: `http://127.0.0.1:4000` (или `:3000`).

### Первый скан

1. На главной введите **URL цели** (только то, на что у вас есть разрешение тестировать).
2. Выберите **пресет** или настройте модули вручную.
3. Нажмите запуск — откроется страница скана с прогрессом.
4. Смотрите вкладки:
   - **Findings** — находки (уязвимости и замечания).
   - **Live** — журнал: что сканер делал по шагам, «цель фазы», кнопка **Explain (RAG)**.
   - **AI** — пост-анализ Ollama (после завершения скана).
5. **PDF отчёт** — кнопка в панели инструментов скана.

---

## 2. Рекомендуемые настройки

| Ситуация | Пресет / настройки |
|----------|-------------------|
| Первый раз, не знаете цель | **Quick** + `safe_mode` включён |
| Обычный pentest web | **Standard** — crawl, fuzz, secrets, security |
| Максимум проверок (осторожно) | **Full** — без safe_mode, больше payload, active exploit |
| Только пассивно | Отключите **fuzz** и **active**, оставьте recon + crawl + secrets |

### Safe mode (рекомендуется по умолчанию)

- Не шлёт тяжёлые SSRF (metadata, 127.0.0.1) и time-based SQLi в fuzz.
- Меньше попыток brute login.
- Меньше ложных срабатываний на проде.
- При повторных ответах 403/429 сканер автоматически увеличивает паузу и прекращает новые запросы после порога блокировки.
- Перед фазами выполняется preflight-проверка цели. Если TLS/сеть недоступны, скан завершается как `error`, а не показывает неподтверждённый `secure`.

Если у авторизованной цели неполная цепочка TLS-сертификатов, можно временно добавить в локальный `.env`:

```text
HTTP_VERIFY_TLS=false
```

По умолчанию проверка TLS включена. Отключайте её только для разрешённого тестирования и учитывайте предупреждение в отчёте.

### Как понимать неполное покрытие

`0 findings` не означает, что сайт полностью безопасен. Проверьте на вкладке **Live** и в сводках модулей:

- `pages_visited`, `endpoints_discovered`, `forms_found`;
- количество проверенных путей в **Dir discovery** и **Secrets**;
- `endpoints_tested` в **Fuzz**.

Если preflight завершился ошибкой, скан получает статус `error` и проверки считаются невыполненными. Старые сканы не пересчитываются автоматически — после исправления сети или TLS запустите новый скан.

### Threat types (типы атак в fuzz)

Отметьте то, что релевантно приложению. Наведите на чип — подсказка в UI.

Минимум для API/форм: **sqli**, **xss**, **idor**, **csrf**, **cors**.

### Брутфорс паролей (модуль **credential_brute**)

Словари **`user.txt`** и **`passwords.txt`** лежат в `data/wordlists/` **в Git** — после clone пути уже рабочие.

1. Вкладка **Modules** → включите **credential_brute** (отдельно от **active**).
2. Для **полного** перебора всех ~10k паролей: выключите **safe_mode** (пресет Red team или вручную).
3. **active** = SQLi, upload, phpMyAdmin — без login spray (spray только в credential_brute).

Долгий скан — нормально: 400 логинов × 10k паролей на каждую форму входа.

### Docker (Kali sandbox) — когда поднимать

**Большинству сканов Docker не нужен.** Словари, fuzz, crawl, credential_brute и PDF работают на обычном backend.

Поднимайте sandbox только если нужны **сетевые/infra-инструменты**:

```powershell
docker compose -f docker-compose.red.yml up -d red-sandbox
```

| Нужен Docker? | Ситуация |
|---------------|----------|
| **Нет** | Пресеты Quick / Standard / Full **без** модуля **infra** |
| **Нет** | **credential_brute**, fuzz, Ollama (AI / Explain) |
| **Да** | Включён модуль **infra** (авто nmap + MSF aux в скане) |
| **Да** | Пресет **Red team DAST** (`infra` включён) |
| **Да** | На странице скана: **Дополнительно** → Kali sandbox (ручной nmap/shell) |
| **Да** | Вкладка **Red** (`/red`) с shell, nmap, nuclei в контейнере |

Полная таблица: **[INFRA_DOCKER.md](INFRA_DOCKER.md)**.

---

## 3. Что именно тестируется (фазы)

Скан идёт по **методологии** (24 фазы, можно сузить список). Основное:

| Фаза | Что делает |
|------|------------|
| **Recon** | Домен, поддомены (crt.sh), технологии |
| **WAF** | Определение WAF/CDN |
| **Crawl** | Страницы, формы, параметры |
| **Dir discovery** | Скрытые пути, admin, backup |
| **Secrets** | `.env`, `.git`, swagger, утечки в ответах |
| **Cache audit** | Cache-Control/ETag/CDN-заголовки, cacheable private URL и безопасный replay без poisoning |
| **Security** | Заголовки, cookies, TLS, CORS, CSRF |
| **Active** | Login spray, active SQLi, upload probes |
| **Fuzz** | SQLi, XSS, SSRF, LFI, SSTI… по выбранным threat types |
| **Verify** | Повтор подозрительных находок |
| **Browser** | DOM XSS (Playwright, опционально) |
| **OOB** | Слепой SSRF/XSS через OAST |
| **Infra tools** | Nmap + Metasploit aux в Kali (**только** если включён модуль **infra**, нужен Docker) |

Подробнее: `GET /api/v1/scans/options` → `methodology_phases`, `threat_tooltips`.

На вкладке **Live** у событий фазы **«Цель фазы»** — зачем идёт этап (из playbooks).

### Ручная проверка находок (Finding → «Ручная проверка»)

В карточке finding (и в PDF) блок **«Ручная проверка»** состоит из двух частей:

1. **Конкретные шаги** — генерируются из evidence скана (URL, параметр, payload, аномалии). Для каждого шага указаны:
   - **Куда** подставить (метод, параметр, URL);
   - **Payload** (если есть);
   - **Что ожидать** (задержка, SQL-ошибка, отражение, утечка файла…);
   - **Команда** — готовый `curl`, `sqlmap`, `dalfox`, `ffuf`, `jwt_tool` и т.д. (можно копировать в терминал).

2. **Общий checklist (METHODOLOGY)** — справочные пункты из `web_checklist.json` для категории уязвимости.

Шаги подбираются **по категории finding** (`sqli`, `xss`, `lfi`, `ssrf`, `cors`, `jwt`, `env-exposure`, `weak-credentials`, …). Примеры:

| Категория | Что будет в конкретных шагах |
|-----------|------------------------------|
| **sqli** | `'`, `SLEEP(5)`, boolean true/false, UNION, `sqlmap -p param` |
| **xss** | `<script>`, `onerror`, SVG, DOM hash, `dalfox` |
| **lfi / path_traversal** | `/etc/passwd`, php filter, encoding |
| **command_injection** | `; id`, `\| whoami`, backticks |
| **ssrf** | `127.0.0.1`, metadata, internal ports |
| **env-exposure / secrets** | `curl`, `grep` секретов, соседние пути (`.env.local`) |
| **cors / csrf** | запрос с чужим `Origin`, HTML form PoC |
| **jwt** | decode, `jwt_tool` (alg none / bruteforce secret) |
| **weak-credentials** | повтор входа, `hydra` на staging |
| **path-discovery** | проверка найденных путей, `ffuf` |

API: `GET /api/v1/findings/{id}/manual-followup` — поля `concrete_steps`, `summary`, `methodology_summary`, `sections`.

> **Важно:** тяжёлые команды (`sqlmap`, `hydra`, RCE-probe SSTI) помечены как **staging / с разрешением** — используйте только на тестовых стендах в рамках авторизованного пентеста.

Старые findings в БД показывают шаги по текущей логике backend при открытии карточки (перескан не обязателен).

---

## 4. Ollama — где и когда

### Где запускается

Ollama работает **отдельно** на вашей машине (или на сервере рядом с API):

- URL по умолчанию: `http://localhost:11434`
- В `.env`: `AI_PROVIDER=ollama`, `OLLAMA_MODEL=qwen3-coder:30b`

Проверка: `GET http://localhost:8000/api/v1/ai/health`

### На каких этапах используется

| Этап | Ollama нужен? | Что делает |
|------|---------------|------------|
| Сам скан (crawl, fuzz, …) | **Нет** | Детерминированные сканеры |
| **AI analysis** (вкладка AI) | **Да** | Planner, recon summary, разбор findings, executive summary |
| **Explain (RAG)** на событии Live | **Да** | Объяснение шага + контекст из Vault |
| **PDF** executive summary | Опционально | Берётся из AI notes, если уже запускали анализ |

RAG-индекс (`data/knowledge/rag_index.json`) — локальные фрагменты cheatsheets; к Ollama не привязан, но подмешивается в промпт при AI/Explain.

### Если Ollama выключена

- Скан **полностью работает**: findings, Live, PDF без AI-текста (только находки и журнал).
- Кнопки **AI analysis** и **Explain** вернут ошибку 400/503 с понятным текстом.
- В PDF будет блок «No AI executive summary» — остальное в отчёте есть.

---

## 5. Управление сканами и отчётами

На странице скана и в списке:

- **Скрыть** — скан не показывается в списке (можно включить «Показать скрытые»).
- **Удалить** — мягкое удаление (можно восстановить через API `POST …/restore`).
- **Удалить навсегда** — удаление из БД и PDF-файлов отчётов.
- **Удалить PDF** — только файл отчёта, скан и findings остаются.

---

## 6. Полезные команды

```powershell
# Синхронизация wordlists + RAG из Vault/SecLists
powershell -File backend\scripts\sync_all_knowledge.ps1

# Тесты backend
cd backend
pytest tests/ -q
```

Документация для агентов: [PROJECT_STATE.md](PROJECT_STATE.md), [TROUBLESHOOTING.md](TROUBLESHOOTING.md).
