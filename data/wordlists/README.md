# WEBAUDIT wordlists

Положите сюда текстовые файлы (одна строка = одно значение). Путь задаётся в `.env`:

```env
WORDLISTS_DIR=../data/wordlists
CREDENTIAL_USERNAMES_PATH=../data/wordlists/user.txt
CREDENTIAL_PASSWORDS_PATH=../data/wordlists/passwords.txt
MAX_FUZZ_PAYLOADS_PER_PARAM=40
```

Перезапустите backend после добавления файлов.

## Брутфорс (логин / пароль)

| Файл | Назначение |
|------|------------|
| `user.txt` | Логины для spray (**основной**, из `E:\user.txt`) |
| `passwords.txt` | Пароли для spray (**основной**, из `E:\passwords.txt`, ~10k строк) |
| `bruteforce_usernames.txt` | Запасной список, если `CREDENTIAL_USERNAMES_PATH` не задан |
| `bruteforce_passwords.txt` | Запасной список, если `CREDENTIAL_PASSWORDS_PATH` не задан |

Можно по-прежнему указать абсолютные пути в `.env` — они имеют приоритет над файлами в этой папке.

## Импорт из SecLists

```powershell
python backend/scripts/import_seclists_wordlists.py --seclists "E:/SecLists-master"
```

Добавляет уникальные строки поверх текущих файлов (Vault, ваши `user.txt` / `passwords.txt` сохраняются первыми).

## Импорт из Vault

Payload и пути из `E:\Other\PenTest\Vault` уже выгружены в эту папку. Повторная синхронизация:

```powershell
python backend/scripts/import_vault_wordlists.py --vault "E:/Other/PenTest/Vault"
```

Добавляйте свои строки в любой `*.txt` — backend подхватит после перезапуска.

## Fuzz (инъекции по типу угрозы)

Имя файла = тип угрозы в UI. Строки **дополняют** встроенный каталог.

| Файл | Угроза |
|------|--------|
| `sqli_core.txt` | SQLi — **первые 28** prob в fuzz, затем `sqli.txt` |
| `sqli.txt` | SQL injection (полный список) |
| `ssrf.txt` | SSRF (fuzz) |
| `xss.txt` | XSS |
| `ssti.txt` | SSTI |
| `path_traversal.txt` | Path traversal |
| `lfi.txt` | LFI |
| `open_redirect.txt` | Open redirect |
| `command_injection.txt` | Command injection |
| `header_injection.txt` | Header injection |
| `prototype_pollution.txt` | Prototype pollution |
| `xxe.txt` | XXE |
| `nosql_injection.txt` | NoSQL |
| `insecure_deserialization.txt` | Deserialization |
| `http_smuggling.txt` | HTTP smuggling |

## Active / extended (отдельные фазы)

| Файл | Назначение |
|------|------------|
| `sqli_active.txt` | Только фаза **Active SQLi** (если файла нет — встроенные пробы) |
| `ssrf_extended.txt` | **Extended SSRF** (metadata URL); только без `safe_mode` |
| `sensitive_paths.txt` | **Secrets** scanner — `.env`, `.git`, backup, swagger… |
| `admin_paths.txt` | **Secrets** — admin/login paths |
| `common_dirs.txt` | **Dir discovery** — 72 путей (FFUF/SecLists стиль) |

## Строки «только полный скан»

Префикс `!` в начале строки = payload **не** используется в `safe_mode` (только Red / full):

```text
' OR '1'='1
!http://127.0.0.1/
!http://169.254.169.254/latest/meta-data/
```

Строки с `#` в начале — комментарии.

## Лимиты

`MAX_FUZZ_PAYLOADS_PER_PARAM` в `.env` — максимум payload на параметр (встроенные + файл).

Статус файлов: `GET /api/v1/scans/options` → поле `wordlists`.
