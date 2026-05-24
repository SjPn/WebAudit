"""Ollama connectivity and model availability checks."""

from __future__ import annotations

import httpx

from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()


async def check_ollama(*, probe_chat: bool = False) -> dict:
    """Return {ok, message, models, model_ready}."""
    base = settings.ollama_base_url.rstrip("/")
    model = settings.ollama_model
    result: dict = {
        "ok": False,
        "message": "",
        "base_url": base,
        "model": model,
        "models": [],
        "model_ready": False,
    }

    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
            tags_resp = await client.get(f"{base}/api/tags")
            if tags_resp.status_code != 200:
                result["message"] = f"Ollama returned HTTP {tags_resp.status_code} on /api/tags"
                return result
            data = tags_resp.json()
            names = [m.get("name", "") for m in data.get("models", []) if m.get("name")]
            result["models"] = names

            def _matches(requested: str, installed: str) -> bool:
                if requested == installed:
                    return True
                req_base = requested.split(":")[0]
                inst_base = installed.split(":")[0]
                return req_base == inst_base and (
                    ":" not in requested or requested in installed or installed.startswith(requested)
                )

            model_ready = any(_matches(model, n) for n in names)
            result["model_ready"] = model_ready

            # Warn on very large local models (common cause of OOM / HTTP 500)
            for m in data.get("models", []):
                if _matches(model, m.get("name", "")):
                    ps = (m.get("details") or {}).get("parameter_size", "")
                    if ps and any(x in ps for x in ("30", "32", "70")):
                        result["model_size_warning"] = (
                            f"Model reports {ps} — needs substantial RAM/VRAM. "
                            "If /api/chat returns 500 or Ollama crashes, use OLLAMA_MODEL=qwen2.5-coder:7b "
                            "or llama3.2 instead."
                        )
                    break

            if not model_ready:
                result["message"] = (
                    f"Model '{model}' not found in Ollama. Available: {', '.join(names[:8]) or 'none'}. "
                    f"Run: ollama pull {model}"
                )
                return result

            if probe_chat:
                payload = {
                    "model": model,
                    "messages": [{"role": "user", "content": "Reply with OK only."}],
                    "stream": False,
                    "options": {"num_predict": 16, "temperature": 0},
                }
                if "qwen3" in model.lower():
                    payload["think"] = False
                chat_resp = await client.post(
                    f"{base}/api/chat",
                    json=payload,
                    timeout=httpx.Timeout(120.0, connect=10.0),
                )
                if chat_resp.status_code != 200:
                    body = chat_resp.text[:400]
                    result["message"] = (
                        f"Ollama /api/chat failed (HTTP {chat_resp.status_code}). "
                        f"Often OOM or model load error for large models. Detail: {body}"
                    )
                    return result

            result["ok"] = True
            result["message"] = "Ollama is ready"
            return result
    except httpx.ConnectError:
        result["message"] = (
            f"Cannot connect to Ollama at {base}. Start Ollama (ollama serve) and ensure it is running."
        )
    except httpx.ReadTimeout:
        result["message"] = (
            f"Ollama at {base} did not respond in time. It may be loading '{model}' — wait and retry, "
            "or use a smaller model (e.g. llama3.2, qwen2.5-coder:7b)."
        )
    except httpx.RemoteProtocolError:
        result["message"] = (
            f"Ollama at {base} closed the connection (often crashed loading '{model}'). "
            "Restart Ollama and try a smaller OLLAMA_MODEL."
        )
    except Exception as e:
        logger.warning("ollama_health_failed", error=str(e))
        result["message"] = str(e)
    return result
