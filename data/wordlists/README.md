# WEBAUDIT wordlists

Одна папка `data/wordlists/` (или `WORDLISTS_DIR` в `.env`). После `git clone` словари **уже в репозитории** — отдельно подключать не нужно.

```env
WORDLISTS_DIR=../data/wordlists
CREDENTIAL_USERNAMES_PATH=../data/wordlists/user.txt
CREDENTIAL_PASSWORDS_PATH=../data/wordlists/passwords.txt
```

## Брутфорс логинов (модуль **credential_brute**)

| Файл | Строк | Назначение |
|------|-------|------------|
| `user.txt` | ~400 | Логины (SecLists + ваши) |
| `passwords.txt` | ~10 800 | Полный список паролей (RockYou-порядок) |
| `passwords-top500.txt` | 500 | Топ по анализу утечек (рекомендуется) |
| `users-top150.txt` | 150 | Самые частые логины |
| `credential_analysis.json` | — | Статистика и топ-20 (генерируется скриптом) |
| `bruteforce_usernames.txt` | запасной | Если `user.txt` нет |
| `bruteforce_passwords.txt` | запасной | Если `passwords.txt` нет |

В UI включите модуль **credential_brute** и выберите словарь:

- **Топ-500** — до **500 попыток** на форму (топ-пароли × до 10 логинов), не полный картезиан 75k.
- **Полный ~10k** — `passwords.txt` × `user.txt` (часы при safe_mode выкл).

Пересобрать топ-500 после правки `passwords.txt`:

```powershell
backend\.venv\Scripts\python.exe backend\scripts\build_credential_toplists.py
```

- **safe_mode выкл** + полный словарь → все ~10k паролей на пользователя.
- **safe_mode вкл** → лимит попыток (`CREDENTIAL_MAX_ATTEMPTS_SAFE` в `.env`).

Обновить словари после правок Vault/SecLists:

```powershell
powershell -File backend\scripts\sync_all_knowledge.ps1
```

## Fuzz / прочее

| Файл | Назначение |
|------|------------|
| `sqli_core.txt` | SQLi — первыми в fuzz |
| `sqli.txt`, `xss.txt`, … | Полные списки по типам угроз |
| `sensitive_paths.txt`, `common_dirs.txt` | Secrets / dir discovery |

`MAX_FUZZ_PAYLOADS_PER_PARAM=160` в `.env`.

См. [docs/WORDLISTS.md](../../docs/WORDLISTS.md), [docs/USER_GUIDE.md](../../docs/USER_GUIDE.md).

---

## Docker (Kali) — нужен ли для словарей?

**Нет.** `user.txt`, `passwords.txt`, fuzz-списки и `sync_all_knowledge.ps1` работают **без Docker**.

Docker нужен только если вы используете **shell / nmap / metasploit** (модуль **infra**, пресет **Red**, панель Kali на странице скана или вкладка **Red**).

| Скан / действие | Docker |
|-----------------|--------|
| Quick, Standard, Full **без** модуля **infra** | не нужен |
| **credential_brute** (login spray) | не нужен |
| Fuzz, crawl, secrets, AI (Ollama) | не нужен |
| Модуль **infra** или пресет **Red team** | **нужен** `red-sandbox` |
| Ручной nmap/msf в «Дополнительно» на скане | **нужен** |

Подробно: **[docs/INFRA_DOCKER.md](../../docs/INFRA_DOCKER.md)**.
