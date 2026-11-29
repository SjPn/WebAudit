# Docker (Kali sandbox) — когда нужен

Контейнер **`webaudit-red-sandbox`** — изолированный Kali, куда WEBAUDIT отправляет команды через `docker exec`.  
Обычный DAST-скан **работает без Docker**.

## Антивирус и сборка образа

При `docker compose build` Windows-антивирус иногда **блокирует загрузки с `kali.download`** (пакеты Metasploit, crackmapexec и т.д.). Это нормально для Kali-образа.

**Если контейнер уже запущен** — пересборка не нужна. Проверка:

```powershell
powershell -File scripts\verify_infra_sandbox.ps1
```

Если build упал, но контейнер **Up** и в нём есть `nuclei` / `nmap` — всё рабочее. Пересобирай только когда нужны новые инструменты в образе.

Исключения для AV (по желанию): Docker Desktop, папка `E:\MyPyPro\WEBAUDIT`, бинарники с **github.com** (nuclei) — не с kali.org.

---

## Команда запуска

```powershell
cd e:\MyPyPro\WEBAUDIT
docker compose -f docker-compose.red.yml up -d red-sandbox
```

Проверка: на странице скана → **Дополнительно** → блок **Kali sandbox** должен быть **online**,  
или `GET /api/v1/scans/options` → `infra.sandbox_available: true`.

Остановить:

```powershell
docker compose -f docker-compose.red.yml stop red-sandbox
```

---

## Docker **не нужен** (типичные сканы)

| Что делаете | Модули / пресеты | Почему без Docker |
|-------------|------------------|-------------------|
| Первый обзор сайта | **Quick**, **Standard** | Только HTTP: crawl, headers, fuzz, secrets |
| Полный web-аудит | **Full** (без **infra**) | То же + credential_brute, active — всё из backend |
| Брутфорс логинов | **credential_brute** + `user.txt` / `passwords.txt` | HTTP spray, словари на диске |
| Fuzz SQLi/XSS/SSRF | **fuzz** + threat types | Payloads из `data/wordlists/` |
| AI-разбор и Explain | Вкладки **AI** / **Live** | Нужен **Ollama**, не Docker |
| PDF-отчёт | Кнопка PDF | Локальная генерация |
| Синхронизация знаний | `sync_all_knowledge.ps1` | Файлы Vault/SecLists → `data/` |

**Итог:** если вы не включали **infra**, не открывали панель Kali и не пользуетесь вкладкой **Red** с shell/nmap — Docker можно не ставить.

---

## Docker **нужен** в этих случаях

| Случай | Где включить | Что пойдёт в контейнер |
|--------|--------------|------------------------|
| Авто **nmap + Metasploit aux** во время скана | Модуль **infra** при старте скана | Фаза `infra_tools` после recon |
| Пресет **Red team DAST** | Пресет **Red** на главной | `infra: true` + остальные агрессивные модули |
| Ручные команды на странице скана | **Дополнительно** → Kali sandbox | `nmap`, `nuclei`, `msf`, `crackmapexec`, свой shell |
| AI просит nmap/shell | `INFRA_AI_TOOLS_ENABLED=true` в `.env` | Инструменты `sandbox_exec`, `nmap_scan`, `nuclei_scan` |
| Вкладка **Red** / автономный агент | UI `/red` или `docker-compose.red.yml` (red-agent) | `sandbox_exec`, nmap, nuclei, ffuf, msf, CME |
| Nuclei **из sandbox** (кнопка в UI infra) | Панель Kali → **Nuclei** | В контейнере, если локально `nuclei` не установлен |

Фаза **nuclei** в основном скане (`enable_nuclei` в методологии) использует **локальный** бинарник `nuclei` на хосте, если он есть — это **не** тот же путь, что Kali sandbox (см. [TROUBLESHOOTING.md](TROUBLESHOOTING.md)).

---

## Какой модуль включать в UI

| Цель | Включить | Docker |
|------|----------|--------|
| Только веб (формы, API, fuzz) | recon, crawl, fuzz, security… **без infra** | Нет |
| Login spray | **credential_brute** | Нет |
| Сетевой порт-скан цели | **infra** | Да |
| AD/SMB намёки после web | **infra** + подсказки в finding | Да (для CME; playbooks и без Docker) |
| Полный red-style | Пресет **Red** | Да (для infra-фазы и Kali-панели) |

---

## Переменные `.env`

```env
INFRA_SANDBOX_ENABLED=true
INFRA_SANDBOX_CONTAINER=webaudit-red-sandbox
INFRA_SANDBOX_TIMEOUT=120
INFRA_AI_TOOLS_ENABLED=true
```

Если `INFRA_SANDBOX_ENABLED=false`, модуль **infra** и API `/infra/*` вернут «sandbox disabled», даже при запущенном контейнере.

---

## Частые ошибки

| Симптом | Решение |
|---------|---------|
| Kali **offline** в UI | `docker compose -f docker-compose.red.yml up -d red-sandbox` |
| `docker CLI not found` | Установить Docker Desktop, перезапустить терминал |
| `Is 'webaudit-red-sandbox' running?` | `docker ps` — контейнер должен быть Up |
| Скан прошёл, но nmap пустой | Модуль **infra** не был включён — только ручной запуск в **Дополнительно** |
| Red agent без shell | Поднять весь стек: `docker compose -f docker-compose.red.yml up -d` |

---

## Инструменты в контейнере (после build)

| Tool | Назначение |
|------|------------|
| nmap | infra-фаза, ручной запуск |
| nuclei | фаза nuclei + кнопка Nuclei (в контейнере v3.3.8) |
| sqlmap | кнопка Sqlmap |
| msfconsole | Metasploit aux (HTTP scanners) |
| ffuf | Red agent |
| crackmapexec / netexec | SMB (если установлен в образе) |

Пересборка после правок Dockerfile:

```powershell
docker compose -f docker-compose.red.yml build red-sandbox
docker compose -f docker-compose.red.yml up -d red-sandbox
```

## См. также

- [USER_GUIDE.md](USER_GUIDE.md) — пресеты и модули
- [RED_TEAM.md](RED_TEAM.md) — вкладка Red
- [red/README.md](../red/README.md) — отдельный стек `:8100`
- [data/wordlists/README.md](../data/wordlists/README.md) — словари **без** Docker
