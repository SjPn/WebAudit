# Credential wordlists — analysis & modes

## Summary

| Mode | Passwords | Usernames | Typical pairs (1 user) |
|------|-----------|-----------|-------------------------|
| **top500** (default) | `passwords-top500.txt` (500) | до 10 логинов | **≤500** попыток на форму |
| **full** | `passwords.txt` (~10 889) | `user.txt` (~405) | up to ~10k |

## How top-500 was built

Script: `backend/scripts/build_credential_toplists.py`

1. **RockYou order** — `passwords.txt` already lists passwords by breach frequency (lines 1–500 ≈ global top).
2. **Cross-breach seed** — NordPass / SplashData / OWASP-style common passwords (weighted).
3. **Composite score** — file position + seed rank + heuristics (short passwords, years, keyboard walks).
4. **Dedupe** → `passwords-top500.txt`.

Usernames: same method on `user.txt` + admin/root/service account seeds → `users-top150.txt`.

Full machine-readable report: `data/wordlists/credential_analysis.json`.

## Regenerate after editing wordlists

```powershell
backend\.venv\Scripts\python.exe backend\scripts\build_credential_toplists.py
```

## UI / API

- New scan → module **credential_brute** → **Топ-500** or **Полный ~10k**.
- Red preset selects **full** + `safe_mode` off.
- Scan config keys: `credential_wordlist_mode` (`top500` | `full`), `credential_full_wordlist` (true only for full + safe_mode off).

## Env (optional overrides)

```env
CREDENTIAL_PASSWORDS_TOP_PATH=../data/wordlists/passwords-top500.txt
CREDENTIAL_USERNAMES_TOP_PATH=../data/wordlists/users-top150.txt
CREDENTIAL_WORDLIST_MODE_DEFAULT=top500
```
