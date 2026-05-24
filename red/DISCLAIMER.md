# WEBAUDIT-Red — Legal & Safety Disclaimer

**WEBAUDIT-Red is a separate offensive-security product.** It can execute security tools inside an isolated sandbox (nmap, nuclei, ffuf, etc.) under AI agent direction.

## You MUST

1. Have **written authorization** to test every target.
2. Run sandbox and agent in **isolated Docker networks** — never on production host without isolation.
3. Store authorization text in `RED_AUTHORIZATION_FILE` or pass `--auth-text` (min 20 characters).
4. Review the audit log (`RED_AUDIT_DIR`) — every command is recorded.

## WEBAUDIT (main product) vs WEBAUDIT-Red

| | WEBAUDIT | WEBAUDIT-Red |
|---|----------|--------------|
| Shell / nmap / metasploit | No | Yes (sandbox only) |
| Deterministic DAST pipeline | Yes | Optional via bridge |
| AI agent with tool loop | Post-scan only | Full engagement loop |
| Default audience | AppSec / compliance | Authorized red team / lab |

## No warranty

Authors are not responsible for misuse. Unauthorized access is illegal.
