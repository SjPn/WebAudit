"""Per-module external dependencies for UI hints (Docker, Playwright, Ollama)."""

from __future__ import annotations

MODULE_REQUIREMENTS_META: dict[str, dict[str, str]] = {
    "infra": {
        "requires": "docker",
        "label_ru": "Kali sandbox (Docker)",
        "hint_ru": "docker compose -f docker-compose.red.yml up -d red-sandbox",
        "doc": "docs/INFRA_DOCKER.md",
    },
    "browser": {
        "requires": "playwright",
        "label_ru": "Playwright на сервере API",
        "hint_ru": "pip install playwright && playwright install chromium (в backend venv)",
        "doc": "docs/TROUBLESHOOTING.md",
    },
}

AI_FEATURES_RU = [
    "вкладка AI — разбор findings",
    "Live — кнопка Explain (RAG)",
    "PDF — executive summary из AI notes",
]


def playwright_available() -> bool:
    try:
        import playwright  # noqa: F401

        return True
    except ImportError:
        return False


async def ollama_reachable(base_url: str) -> bool:
    try:
        import httpx

        url = f"{base_url.rstrip('/')}/api/tags"
        async with httpx.AsyncClient(timeout=2.5) as client:
            resp = await client.get(url)
            return resp.status_code == 200
    except Exception:
        return False
