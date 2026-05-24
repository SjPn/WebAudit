# Credential Spray & Username Enumeration

> **Authorized testing only.** Use only on targets you own or have written permission to test.

## Overview

During the **active exploit** phase (`enable_active: true`), WEBAUDIT:

1. **Discovers** potential login names from the target site (WordPress, blog authors, crawled `/author/` links).
2. **Loads** usernames and passwords from **your local wordlist files** (one value per line).
3. **Sprays** login forms (including `/admin`, `wp-login.php`, etc.) with combinations `username × password`, respecting rate limits and caps.

Built-in pairs (`admin`/`admin`, …) are used only when wordlist paths are **not** configured.

## Wordlist files (optional)

If env paths are unset, the scanner uses `WORDLISTS_DIR` (default `./data/wordlists`):

- `bruteforce_usernames.txt`
- `bruteforce_passwords.txt`

See [WORDLISTS.md](WORDLISTS.md) for injection payload files (`sqli.txt`, `ssrf.txt`, …).

## Configuration (`.env`)

```env
WORDLISTS_DIR=./data/wordlists
CREDENTIAL_USERNAMES_PATH=../data/wordlists/user.txt
CREDENTIAL_PASSWORDS_PATH=../data/wordlists/passwords.txt
CREDENTIAL_MAX_USERNAMES=50
CREDENTIAL_MAX_PASSWORDS_PER_USER=80
CREDENTIAL_MAX_ATTEMPTS_SAFE=30
CREDENTIAL_MAX_ATTEMPTS_FULL=800
```

| Variable | Default | Meaning |
|----------|---------|---------|
| `CREDENTIAL_USERNAMES_PATH` | — | File with one login per line |
| `CREDENTIAL_PASSWORDS_PATH` | — | File with one password per line |
| `CREDENTIAL_MAX_USERNAMES` | `50` | Max distinct logins per spray |
| `CREDENTIAL_MAX_PASSWORDS_PER_USER` | `80` | Max passwords tried per login |
| `CREDENTIAL_MAX_ATTEMPTS_SAFE` | `30` | Total attempts per form when `safe_mode: true` |
| `CREDENTIAL_MAX_ATTEMPTS_FULL` | `800` | Total attempts per form when `safe_mode: false` |

Per-scan overrides (in `scan.config` JSON):

- `credential_usernames_path`
- `credential_passwords_path`
- `credential_max_usernames`
- `credential_max_passwords_per_user`
- `credential_max_attempts`

Restart **backend** after changing `.env`.

## Combination logic

1. **Usernames** = discovered on site **first**, then lines from `CREDENTIAL_USERNAMES_PATH` (deduplicated).
2. **Passwords** = lines from `CREDENTIAL_PASSWORDS_PATH` in file order.
3. **Pairs** = nested loop: for each username (up to `CREDENTIAL_MAX_USERNAMES`), for each password (up to `CREDENTIAL_MAX_PASSWORDS_PER_USER`), until `CREDENTIAL_MAX_ATTEMPTS_*` total pairs.

Example: 123 logins × 10 001 passwords = 1.2M theoretical pairs → capped at 30 (safe) or 800 (full) per login form.

Delay between attempts: **1.5 s** (safe) / **0.8 s** (full). Stops on first successful login per form.

## Username discovery

| Source | Method |
|--------|--------|
| WordPress REST | `GET /wp-json/wp/v2/users` → `slug`, display name |
| WordPress author IDs | `GET /?author=1` … `15` → redirect to `/author/{slug}/` |
| Crawl | URLs and HTML with `/author/…`, `rel="author"` |
| Blog pages | GET pages matching `/blog/`, `/news/`, `/post/`, … |

From display name **Ivan Petrov** / slug `ivan-petrov`, variants are generated:

`ivan`, `petrov`, `ivan.petrov`, `ivan_petrov`, `ivanpetrov`, `i.petrov`, …

Finding: **Potential usernames discovered (N)** (`category: username-enum`).

## Admin login handling

URLs matching `/admin`, `/wp-login.php`, `/signin`, etc. are treated as **admin** forms. Same wordlist spray applies; built-in fallback uses a larger admin pair list when wordlists are absent.

## Manual credential API (separate)

`POST /api/v1/scans/{id}/credentials` — uses `CredentialAuditor` with explicit approval and a **single** password wordlist file. Does not run automatically during scans.

## Code locations

```
backend/app/scanners/login_attacker.py      # Spray orchestration
backend/app/scanners/username_enumerator.py # Site username discovery
backend/app/scanners/wordlists.py           # File load + cartesian caps
backend/app/scanners/active_exploit.py      # Phase entry
backend/app/config.py                       # Settings fields
```

## Security notes

- Filenames containing `breach` or `stolen` are rejected.
- No built-in breach/leaked password databases.
- `safe_mode` limits attempts and uses shorter built-in lists when wordlists are missing.
- Scope and rate limiting still apply via `ScopedHttpClient`.
