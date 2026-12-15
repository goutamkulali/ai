"""Local-first LLM provider abstraction with deterministic offline fallback."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from typing import Optional

from config.settings import AppSettings, get_settings


class BaseLLMProvider(ABC):
    """Abstract interface for narrative generation providers."""

    provider_name: str = "base"

    @abstractmethod
    def generate(self, prompt: str, fallback_text: str) -> str:
        """Generate analyst text from prompt, falling back safely if unavailable."""


class LocalDeterministicProvider(BaseLLMProvider):
    """Zero-dependency offline provider returning structured deterministic narratives."""

    provider_name = "local_deterministic"

    def generate(self, prompt: str, fallback_text: str) -> str:
        return fallback_text


class OllamaProvider(BaseLLMProvider):
    """Optional local Ollama HTTP provider (strictly localhost, falls back cleanly)."""

    provider_name = "ollama_local"

    def __init__(self, base_url: str, model: str, timeout_sec: float = 8.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_sec = timeout_sec

    def generate(self, prompt: str, fallback_text: str) -> str:
        payload = json.dumps(
            {
                "model": self.model,
                "prompt": prompt,
                "stream": False,
                "options": {"temperature": 0.2},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                response_text = str(body.get("response", "")).strip()
                if response_text:
                    return response_text
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            pass
        return fallback_text


def get_llm_provider(settings: Optional[AppSettings] = None) -> BaseLLMProvider:
    """Instantiate configured local LLM provider."""
    cfg = settings or get_settings()
    if cfg.llm_provider == "ollama":
        return OllamaProvider(base_url=cfg.ollama_base_url, model=cfg.ollama_model)
    return LocalDeterministicProvider()
