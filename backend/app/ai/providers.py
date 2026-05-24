"""LLM provider abstraction (OpenAI + Ollama)."""

import json
from abc import ABC, abstractmethod
from typing import Any

import httpx

from app.config import get_settings
from app.logging_config import get_logger

logger = get_logger(__name__)
settings = get_settings()


class LLMProvider(ABC):
    @abstractmethod
    async def complete(self, prompt: str, system: str | None = None) -> str:
        pass


class OpenAIProvider(LLMProvider):
    def __init__(self, api_key: str, model: str, base_url: str | None = None) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url

    async def complete(self, prompt: str, system: str | None = None) -> str:
        from openai import AsyncOpenAI

        kwargs: dict = {"api_key": self.api_key}
        if self.base_url:
            kwargs["base_url"] = self.base_url.rstrip("/")
        client = AsyncOpenAI(**kwargs)
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})

        response = await client.chat.completions.create(
            model=self.model,
            messages=messages,  # type: ignore[arg-type]
            max_tokens=4096,
            temperature=0.2,
        )
        return response.choices[0].message.content or ""


def _truncate(text: str, limit: int = 12000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + "\n\n[... truncated for model context ...]"


class OllamaProvider(LLMProvider):
    def __init__(self, base_url: str, model: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model

    def _build_payload(self, messages: list[dict[str, str]]) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": 0.2,
                "num_predict": 2048,
                "num_ctx": 8192,
            },
        }
        # Qwen3 thinking models can break / hang without think=false (Ollama 0.5+)
        if "qwen3" in self.model.lower():
            payload["think"] = False
        return payload

    async def complete(self, prompt: str, system: str | None = None) -> str:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": _truncate(system, 4000)})
        messages.append({"role": "user", "content": _truncate(prompt)})

        payload = self._build_payload(messages)
        timeout = httpx.Timeout(600.0, connect=30.0)

        async with httpx.AsyncClient(timeout=timeout) as client:
            try:
                resp = await client.post(f"{self.base_url}/api/chat", json=payload)
            except httpx.ConnectError as e:
                raise RuntimeError(
                    f"Ollama not reachable at {self.base_url}. "
                    "It may have crashed while loading a large model — restart Ollama (ollama serve) "
                    f"or switch to a smaller OLLAMA_MODEL. ({e})"
                ) from e
            except httpx.ReadTimeout as e:
                raise RuntimeError(
                    f"Ollama timed out for model '{self.model}'. Try a smaller model or increase RAM/VRAM."
                ) from e
            except httpx.RemoteProtocolError as e:
                raise RuntimeError(
                    f"Ollama disconnected during inference for '{self.model}' (often OOM / crash). "
                    "Restart Ollama and use a smaller model, e.g. OLLAMA_MODEL=qwen2.5-coder:7b or llama3.2."
                ) from e

            if resp.status_code >= 400:
                detail = resp.text[:500]
                try:
                    err_json = resp.json()
                    detail = err_json.get("error", detail)
                except json.JSONDecodeError:
                    pass
                raise RuntimeError(
                    f"Ollama error HTTP {resp.status_code} for model '{self.model}': {detail}. "
                    "If this is a 30B model, ensure enough GPU/RAM or use e.g. OLLAMA_MODEL=qwen2.5-coder:7b"
                )

            data = resp.json()
            msg = data.get("message") or {}
            content = msg.get("content") if isinstance(msg, dict) else None
            if content:
                return content
            return data.get("response", "")


class NoOpProvider(LLMProvider):
    async def complete(self, prompt: str, system: str | None = None) -> str:
        return (
            "[AI disabled] Configure OPENAI_API_KEY or Ollama to enable AI analysis. "
            f"Prompt length: {len(prompt)} chars."
        )


def get_llm_provider() -> LLMProvider:
    if settings.ai_provider == "openai" and settings.openai_api_key:
        return OpenAIProvider(
            settings.openai_api_key,
            settings.openai_model,
            base_url=settings.openai_base_url,
        )
    if settings.ai_provider == "ollama":
        return OllamaProvider(settings.ollama_base_url, settings.ollama_model)
    return NoOpProvider()


def get_rag_llm_provider() -> LLMProvider:
    """Smaller/faster model for RAG-augmented vuln analysis and Live Explain."""
    if settings.ai_provider == "openai" and settings.openai_api_key:
        return OpenAIProvider(
            settings.openai_api_key,
            settings.openai_model,
            base_url=settings.openai_base_url,
        )
    if settings.ai_provider == "ollama":
        model = settings.ollama_rag_model or settings.ollama_model
        return OllamaProvider(settings.ollama_base_url, model)
    return NoOpProvider()
