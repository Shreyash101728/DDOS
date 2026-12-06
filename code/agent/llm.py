"""LLM client using the Anthropic Messages API with tool use (optional provider; see agent/providers.py)."""
from __future__ import annotations

import os


class LLMError(RuntimeError):
    """The LLM could not be reached or used. The message is written for the administrator."""


class AnthropicLLM:
    def __init__(self, model: str | None = None, max_tokens: int = 2000):
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        if not key or key.startswith("sk-ant-..."):
            raise LLMError("ANTHROPIC_API_KEY is empty or still the placeholder from .env.example. Set a real key, or use another provider "
                           "(--provider ollama or --provider mock).")
        import anthropic
        self._anthropic = anthropic
        self.client = anthropic.AsyncAnthropic()           # reads ANTHROPIC_API_KEY
        self.model = model or os.environ.get("NETASSIST_MODEL", "claude-sonnet-4-6")
        self.max_tokens = max_tokens
        self.name = self.model

    async def preflight(self) -> None:
        """Nothing to check without spending tokens; a bad key is reported on the first request."""

    async def acomplete(self, system, messages, tools):
        try:
            resp = await self.client.messages.create(model=self.model, max_tokens=self.max_tokens, system=system, messages=messages, tools=tools)
        except self._anthropic.APIError as e:
            raise LLMError(f"Anthropic API error: {e}") from e
        out = []
        for b in resp.content:
            if b.type == "text":
                out.append({"type": "text", "text": b.text})
            elif b.type == "tool_use":
                out.append({"type": "tool_use", "id": b.id, "name": b.name, "input": b.input})
        return out
