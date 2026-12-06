"""Chooses the LLM provider. Order: --mock / --provider flag, then NETASSIST_LLM_PROVIDER, then the default (ollama).
There is no silent fallback: if the chosen provider cannot be used, the administrator is told, not quietly given another one."""
from __future__ import annotations

import os
from pathlib import Path

from .llm import AnthropicLLM, LLMError

PROVIDERS = ("ollama", "anthropic", "mock")
DEFAULT_PROVIDER = "ollama"


def load_dotenv(path: Path | None = None) -> None:
    """Loads .env for runs outside Docker. Variables already set in the environment win (compose passes .env itself)."""
    p = path or Path(__file__).resolve().parent.parent / ".env"
    try:
        lines = p.read_text().splitlines()
    except OSError:
        return
    for ln in lines:
        ln = ln.strip()
        if ln and not ln.startswith("#") and "=" in ln:
            k, v = ln.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip("'\""))


def resolve_provider(requested: str | None = None) -> str:
    name = (requested or os.environ.get("NETASSIST_LLM_PROVIDER") or DEFAULT_PROVIDER).strip().lower()
    if name not in PROVIDERS:
        raise LLMError(f"Unknown LLM provider '{name}'. Choose one of: {', '.join(PROVIDERS)}.")
    return name


def create_llm(requested: str | None = None, model: str | None = None):
    name = resolve_provider(requested)
    if name == "mock":
        from .mock_llm import MockLLM
        return MockLLM()
    if name == "anthropic":
        return AnthropicLLM(model=model)
    from .ollama_llm import OllamaLLM
    return OllamaLLM(model=model)
