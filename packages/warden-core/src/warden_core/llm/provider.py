"""OpenAI-compatible provider client (hosted or local Ollama/vLLM) (FR-22)."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Protocol

import httpx


class LLMError(RuntimeError):
    """Provider failure (network, timeout, non-2xx, malformed body)."""


@dataclass(frozen=True)
class LLMResponse:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""
    latency_ms: float = 0.0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens


class Provider(Protocol):
    def complete(self, prompt: str, *, system: str | None = None) -> LLMResponse: ...


class OpenAICompatibleClient:
    """Minimal chat-completions client. No retries: the budget owns failure policy."""

    def __init__(
        self,
        base_url: str = "http://localhost:11434",
        model: str = "qwen3",
        *,
        api_key: str | None = None,
        timeout_seconds: float = 30.0,
        max_tokens: int = 1024,
        temperature: float = 0.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.max_tokens = max_tokens
        self.temperature = temperature
        self._client = client or httpx.Client(timeout=timeout_seconds)
        self._owns_client = client is None

    @property
    def endpoint(self) -> str:
        if self.base_url.endswith("/v1"):
            return f"{self.base_url}/chat/completions"
        return f"{self.base_url}/v1/chat/completions"

    def complete(self, prompt: str, *, system: str | None = None) -> LLMResponse:
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}

        start = time.perf_counter()
        try:
            response = self._client.post(self.endpoint, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise LLMError(f"provider request failed: {type(exc).__name__}: {exc}") from exc
        latency_ms = (time.perf_counter() - start) * 1000

        if response.status_code >= 400:
            raise LLMError(f"provider returned HTTP {response.status_code}")
        try:
            body = response.json()
            text = body["choices"][0]["message"]["content"] or ""
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise LLMError("provider response was not a chat-completions payload") from exc

        usage = body.get("usage") or {}
        return LLMResponse(
            text=text,
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            model=str(body.get("model") or self.model),
            latency_ms=latency_ms,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()
