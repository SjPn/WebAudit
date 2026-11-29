"""Threat-model / crypto design checklist (not DAST probes).

Used for operator questionnaires and AI architecture review prompts.
"""

from __future__ import annotations

from typing import Any

THREAT_MODEL_CHECKLIST: list[dict[str, Any]] = [
    {
        "id": "tm-authn",
        "area": "Authentication",
        "items": [
            "Password storage: Argon2id/bcrypt with unique salt (no MD5/SHA1)",
            "MFA for privileged roles",
            "Session fixation / logout invalidates server-side session",
            "Credential recovery does not leak account existence",
        ],
    },
    {
        "id": "tm-authz",
        "area": "Authorization",
        "items": [
            "Object-level checks on every ID (BOLA/IDOR)",
            "Vertical privilege: user cannot reach admin APIs",
            "Function-level: mass-assignment / role field in body blocked",
        ],
    },
    {
        "id": "tm-crypto",
        "area": "Cryptography",
        "items": [
            "TLS 1.2+ only; HSTS on production",
            "No custom crypto; use vetted libraries",
            "Secrets not in source / frontend bundles",
            "JWT: short TTL, verify signature + aud/iss, no alg=none",
        ],
    },
    {
        "id": "tm-data",
        "area": "Data & privacy",
        "items": [
            "PII minimization and retention policy",
            "Backups encrypted; access audited",
            "Logs scrubbed of secrets / session tokens",
        ],
    },
    {
        "id": "tm-abuse",
        "area": "Abuse & resilience",
        "items": [
            "Login/API rate limits + lockout or CAPTCHA",
            "Idempotency keys on money/coupon/vote actions",
            "CSRF protection on state-changing cookie auth",
        ],
    },
]


def threat_model_bundle() -> dict[str, Any]:
    return {
        "title": "Threat model & crypto design checklist",
        "note_ru": (
            "Это не автоматические DAST-пробы: отметьте вручную или спросите AI по архитектуре. "
            "WEBAUDIT покрывает runtime-уязвимости; дизайн/крипто — чеклист + экспертный разбор."
        ),
        "sections": THREAT_MODEL_CHECKLIST,
        "ai_prompt_hint": (
            "Review the application architecture against each checklist item. "
            "Flag gaps that DAST cannot prove (key management, threat actors, trust boundaries)."
        ),
    }
