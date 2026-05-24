# Модульные wordlists

См. также [CREDENTIAL_SPRAY.md](CREDENTIAL_SPRAY.md).

## Идея

Одна папка `data/wordlists/` (или `WORDLISTS_DIR`), **имя файла = модуль**. Положили `sqli.txt` — fuzz и каталог подхватят строки. Без правки кода.

## SecLists

```powershell
python backend/scripts/import_seclists_wordlists.py --seclists "E:/SecLists-master"
```

Сливает SQLi/XSS/LFI, `common_dirs` (~400), `sensitive_paths`, пароли и логины — без дубликатов, с лимитами на файл.

## Полная синхронизация (рекомендуется)

```powershell
cd e:\MyPyPro\WEBAUDIT
powershell -File backend\scripts\sync_all_knowledge.ps1
```

Порядок: Vault wordlists → SecLists → `clean_wordlists.py` → methodology checklist → HTB playbooks → **RAG index**.

Только Vault-import без SecLists **уменьшит** `sqli.txt` — не делайте так вручную.

## Vault

```powershell
python backend/scripts/import_vault_wordlists.py --vault "E:/Other/PenTest/Vault"
```

`sqli_core.txt` (28 строк) — **первыми** в fuzz, затем `sqli.txt`.  
`WORDLISTS_DIR=../data/wordlists` в `.env` (uvicorn из `backend/`).

## Приоритет

1. **Брутфорс:** `CREDENTIAL_USERNAMES_PATH` / `CREDENTIAL_PASSWORDS_PATH` в `.env`, иначе `bruteforce_usernames.txt` / `bruteforce_passwords.txt` в папке.
2. **Fuzz:** встроенные payload в `app/payloads/catalog.py` + строки из `{threat}.txt`.
3. **Active SQLi:** `sqli_active.txt` или встроенные пробы.
4. **SSRF extended:** `ssrf_extended.txt` или встроенные URL (только без safe_mode).

## Что тестируется «из коробки» (без файлов)

### SQLi

| Где | Что |
|-----|-----|
| **Fuzz** (`sqli`) | `' OR '1'='1`, `1' AND '1'='1`; в full mode ещё `SLEEP`, `UNION` |
| **Active** | quote break, auth bypass, UNION marker `WEBAUDIT_SQLI`; full: time-based SLEEP, union null |

Детекция: SQL-ошибки в теле, маркер UNION, задержка, рост тела ответа.

### SSRF

| Где | Что |
|-----|-----|
| **Fuzz** (`ssrf`) | `127.0.0.1`, `169.254.169.254` — **только safe_mode=false** |
| **Extended** | metadata AWS/GCP, `localtest.me` в параметрах url/redirect/… |
| **OOB** | Collaborator URL в url/redirect + blind XSS в search |

### Остальные fuzz-типы (встроенно)

- **XSS:** script, img onerror, svg, javascript:
- **SSTI:** `{{7*7}}`, `${7*7}`, `#{7*7}`
- **Path traversal / LFI:** `../etc/passwd`, php filter
- **Open redirect:** `//evil.com`, `https://evil.com`
- **Command injection:** `; id`, `| whoami` (unsafe)
- **NoSQL:** `$gt`, `$where` (часть unsafe)
- **XXE, deserialization, smuggling** — expert, mostly unsafe

### Логика (не fuzz-файлы)

CSRF, CORS, IDOR, JWT, GraphQL — отдельные сканеры в `security_suite.py`.

## API

`GET /api/v1/scans/options` → `wordlists.files` показывает, какие файлы найдены и сколько строк.

## Пример `.env`

```env
WORDLISTS_DIR=./data/wordlists
WORDLISTS_DIR=../data/wordlists
CREDENTIAL_USERNAMES_PATH=../data/wordlists/user.txt
CREDENTIAL_PASSWORDS_PATH=../data/wordlists/passwords.txt
MAX_FUZZ_PAYLOADS_PER_PARAM=30
```
