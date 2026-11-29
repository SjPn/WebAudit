# Интеграция базы `E:\Other\PenTest\Vault` в WEBAUDIT

> Анализ Obsidian-vault (~693 `.md`), sibling `E:\Other\PenTest\wordlists`, чеклистов HTB/THM/OSCP.  
> Цель: не дублировать весь Vault в репо, а **подключить извлекаемые знания** к модулям сканера.

---

## Что в Vault (краткая карта)

| Раздел | Содержание | Полезность для WEBAUDIT |
|--------|------------|-------------------------|
| **cybersecurity_cheatsheets/** | HTB Academy: SQLi, XSS, SSRF, ffuf, hashcat, IDOR, file upload, command injection… | **Высокая** — готовые payload в таблицах |
| **HTB ACADEMY/** | Курсы WEB (Ffuf, SSRF, SQLMAP, File Upload, XSS…) | **Высокая** — команды и сценарии |
| **METHODOLOGY/** | Pentest Template: Recon → Enum → Exploit → Post → Report; Checklist (six2dez-style) | **Средняя** — методология и отчёты |
| **Machines/** | Writeup’ы HTB (walk, creds, sqlmap, hashcat) | **Низкая для авто** — нарратив, не wordlist |
| **PENTEST_ALL/** | THM writeups + SjPn cheats (SQLMAP, mimikatz, AD…) | **Смешанная** — AD/post-exploit вне web-DAST |
| **PTSJ/, OSCP Notes/** | Инструменты, перечисление | Справочно |
| **Корень Vault** | Docker, ARP, proxychains, AD-графика | В основном вне web |

**Важно:** отдельные большие wordlist’ы (rockyou, SecLists) у вас, судя по заметкам, лежат в **Kali `/usr/share/seclists`** или `E:\Other\PenTest\wordlists` (там сейчас только `worstpass`). Vault — это **знания и команды**, не каталог `.txt` на тысячи строк.

---

## Что WEBAUDIT уже умеет (стыковка)

| Модуль WEBAUDIT | Аналог в Vault |
|-----------------|----------------|
| Crawl, dir discovery | Ffuf.md, Checklist «directory enumeration», SecLists paths в writeup’ах |
| Fuzz (xss, sqli, ssrf…) | SQL INJECTION FUNDAMENTALS, XSS, SSRF, COMMAND INJECTIONS |
| Active SQLi + login spray | SQLMAP.md, PASSWORD ATTACKS, BROKEN AUTHENTICATION |
| Secrets / .env | Checklist «nuclei-tokens», writeup’ы |
| WAF detect | Checklist «Identify WAF» |
| OOB SSRF | SSRF.md (collaborator), Server-side Attacks |
| Nuclei | Checklist «Run automated scanner (nuclei)» |
| Methodology 24 phases | METHODOLOGY/Checklist.md (recon → web → auth) |
| Wordlists `data/wordlists/*.txt` | Ваши `user.txt` / `passwords.txt` + новые `sqli.txt` из Vault |

---

## Что сейчас тестируется в WEBAUDIT (встроенно)

### SQLi
- **Fuzz:** `' OR '1'='1`, `1' AND '1'='1`; без safe_mode: `SLEEP`, `UNION`
- **Active:** quote break, `' OR '1'='1'--`, UNION marker `WEBAUDIT_SQLI`, time-based SLEEP (full)

**В Vault больше:** union enumeration, `ORDER BY`, `INFORMATION_SCHEMA`, auth bypass из PAT, sqlmap `-r req --dump`

### SSRF
- **Fuzz:** `127.0.0.1`, `169.254.169.254` (только **не** safe_mode)
- **Extended:** AWS/GCP metadata URLs
- **OOB:** Interactsh URL в `url`/`redirect`/`q`/`search`

**В Vault больше:** FTP/HTTP SSRF chains, Gopher, blind через collaborator, `internal.app.local` сценарии

### XSS
- script / img onerror / svg / `javascript:`

**В Vault:** cookie steal, DOM overwrite, `xsstrike`, remote `script.js`

### Прочее fuzz
SSTI, path traversal, LFI, open redirect, command injection (`; id`…), NoSQL, XXE, header injection, prototype pollution

### Не автоматизировано (есть в Vault, нет в WEBAUDIT)
- **AD / Kerberos** (mimikatz, golden ticket, crackmapexec) — другой класс задач
- **Полный sqlmap** как subprocess
- **ffuf/gobuster** как отдельный движок (у нас свой crawler + dir wordlist)
- **Hydra/CME** по SMB/WinRM (только HTTP login spray)
- **Privilege escalation** Linux/Windows

---

## Предложения по внедрению (по приоритету)

### P0 — Быстро, максимум пользы (1–2 дня)

#### 1. Импорт payload из `cybersecurity_cheatsheets` → `data/wordlists/`

Скрипт (предлагается): `backend/scripts/import_vault_wordlists.py`

| Источник Vault | Файл WEBAUDIT |
|----------------|---------------|
| `SQL INJECTION FUNDAMENTALS.md` (таблица SQL Injection) | `sqli.txt` |
| `CROSS-SITE SCRIPTING (XSS).md` | `xss.txt` |
| `COMMAND INJECTIONS.md` | `command_injection.txt` |
| `HTB ACADEMY/WEB/Server-side Attacks/SSRF.md` (URL в примерах) | `ssrf.txt`, `ssrf_extended.txt` |
| `FILE UPLOAD ATTACKS.md` | опционально `file_upload.txt` (новый тип) |

Строки с `!` — только full/red scan. После импорта: `WORDLISTS_DIR=../data/wordlists`.

#### 2. Конфиг `VAULT_PATH`

```env
VAULT_PATH=E:/Other/PenTest/Vault
```

- UI / API: показать «подключён Vault», список импортированных источников
- Кнопка «Re-sync wordlists from Vault» (запуск скрипта или API)

#### 3. Связка `E:\Other\PenTest\wordlists` + SecLists

```env
CREDENTIAL_USERNAMES_PATH=E:/Other/PenTest/wordlists/users.txt
CREDENTIAL_PASSWORDS_PATH=E:/Other/PenTest/wordlists/worstpass
# или rockyou — вынести копию/ссылку в wordlists/
WORDLISTS_DIR=E:/Other/PenTest/wordlists
```

Для **dir discovery** — опция `DIR_WORDLIST_PATH` → `SecLists/Discovery/Web-Content/common.txt` (у вас в заметках постоянно фигурирует).

---

### P1 — Методология и отчёты ✅ (сделано 2026-05-23)

#### 4. Чеклист METHODOLOGY ↔ фазы скана

Сопоставить `METHODOLOGY/Checklist.md` с `methodology_phases` WEBAUDIT:

| Vault Checklist | Фаза WEBAUDIT |
|-----------------|---------------|
| Subdomain enum, gau, wayback | recon, crawl |
| Directory/ffuf, robots | directory_discovery, crawl |
| nuclei, dalfox | fuzz, browser |
| CORS, CSRF | policy |
| Registration / password policy | active, auth_session |
| IDOR | api_checks, idor |

**Сделано:** `import_methodology_checklist.py` → `data/methodology/web_checklist.json`; UI `MethodologyChecklist`; `GET /findings/{id}/manual-followup` + блок в Finding dialog.

**Дополнено (2026-08-28):** `manual_playbooks.py` — **конкретные шаги** по категории finding (payload, ожидаемый результат, готовые команды curl/sqlmap/dalfox/ffuf/jwt_tool). Общий METHODOLOGY-checklist остаётся вторым блоком. См. [USER_GUIDE.md](USER_GUIDE.md) §3.

#### 5. Playbook-подсказки в журнале скана

**Сделано:** `data/knowledge/phase_playbooks.json`; поле `detail.vault_playbook` (goal, why, techniques) на старте фаз; карточка в Live. HTB команды: `machine_commands.json` + `PlaybookHints`.

#### 6. PDF / отчёт

**Сделано:** секция **Manual follow-up (checklist)** под каждым finding в PDF; executive summary через reporting agent с RAG. Конкретные шаги (payload + CLI) включены в PDF и UI с 2026-08-28.

---

### P2 — AI ✅ (сделано 2026-05-23)

#### 7. RAG для Ollama

**Реализовано:**
- `backend/scripts/build_vault_rag_index.py` → `data/knowledge/rag_index.json` (~1005 chunks)
- Источники: `cybersecurity_cheatsheets/`, `HTB ACADEMY/WEB/`, `METHODOLOGY/`
- `backend/app/knowledge/rag.py` — BM25-поиск без внешних зависимостей
- **VulnerabilityAgent** + **ReportingAgent** — контекст Vault в промпте (`OLLAMA_RAG_MODEL`)
- **Live Explain:** `POST /api/v1/scans/{scan_id}/events/{event_id}/explain`
- Входит в `backend/scripts/sync_all_knowledge.ps1`

Red Phase A RAG — **не** подключён (только WEBAUDIT AI + Live).

#### 8. Расширение active-модуля из Vault

| Идея | Источник |
|------|----------|
| Больше SQLi probes | SQL INJECTION FUNDAMENTALS таблица |
| Username mutations | PASSWORD ATTACKS (cewl, username-anarchy — описать в enum) |
| Open redirect checks | WEB ATTACKS + policy |
| File upload probes | FILE UPLOAD ATTACKS |

#### 9. Опциональный sqlmap-bridge (осторожно)

Не «всегда sqlmap», а finding `sqli` → кнопка «Export request for sqlmap» (HAR/req файл). Команда из `SQLMAP.md` в подсказке.

---

### P3 — Вне scope WEBAUDIT (оставить в Vault)

- Mimikatz, BloodHound, Pass-the-Hash, WinRM, NFS, Docker escape
- Полноценный ffuf/gobuster как замена crawler
- Exploit-db / metasploit интеграция

Имеет смысл отдельный режим **«Infrastructure / AD audit»** или внешние tools, не смешивать с DAST.

---

## Рекомендуемая схема папок (ваш PenTest)

```
E:\Other\PenTest\
  Vault\                    # Obsidian — знания (не трогать структуру)
  wordlists\
    bruteforce_usernames.txt
    bruteforce_passwords.txt
    sqli.txt                 # импорт из Vault или SecLists
    ssrf.txt
    xss.txt
    common_dirs.txt          # копия/ссылка на SecLists common
  WEBAUDIT\data\wordlists\   # или WORDLISTS_DIR указывает на wordlists выше
```

Один каталог wordlists на все инструменты — проще, чем парсить 693 md при каждом скане.

---

## Оценка идеи

| Плюс | Минус |
|------|-------|
| Ваши проверенные payload из HTB Academy | Markdown нестабилен для парсинга — нужен скрипт синхронизации |
| Один раз настроил пути — все модули подхватывают | Machine writeup’ы плохо подходят для авто-импорта |
| Методология улучшает отчёт и UI | AD/Windows контент не для web-DAST |
| Совпадает с уже сделанными `*.txt` модулями | Полный sqlmap/hydra — scope creep |

**Вердикт:** идея **правильная**. Оптимальный путь — **не монтировать весь Vault в runtime**, а:

1. **Синхронизировать** табличные payload из `cybersecurity_cheatsheets` → `wordlists/*.txt`
2. **Ссылаться** на METHODOLOGY в UI/PDF/AI
3. **Пути** на `E:\Other\PenTest\wordlists` + SecLists для brute/dir

---

## Сделано (P0 + sync)

1. **`import_vault_wordlists.py`** + **`import_seclists_wordlists.py`** + **`clean_wordlists.py`**
2. **`sqli_core.txt`** (28) — первыми в fuzz; `sqli.txt` / `sqli_active.txt` после SecLists merge
3. **`sync_all_knowledge.ps1`** — полный цикл (не только Vault!)
4. Fuzz/secrets/dir — file-first; **`MAX_FUZZ_PAYLOADS_PER_PARAM=160`**

```powershell
cd e:\MyPyPro\WEBAUDIT
powershell -File backend\scripts\sync_all_knowledge.ps1
```

**Важно:** один только Vault-import **перезаписывает** мелкие файлы — всегда гонять полный sync (SecLists после Vault).

Env: `VAULT_PATH`, `RAG_INDEX_PATH`, `RAG_ENABLED`, `OLLAMA_RAG_MODEL` — см. `.env.example`.
