"""Local LLM through Ollama's native /api/chat endpoint.

Exposes the same acomplete() contract as AnthropicLLM: the agent's history uses Anthropic-style blocks, translated here both ways.
The native API is used rather than the OpenAI-compatible one because it takes options.num_ctx. Ollama's default context is about
4096 tokens and it truncates silently: with 36 tool schemas plus the system prompt, the model would lose its instructions and tools.

Local models also get tool calling wrong in ways hosted APIs do not: arguments as a JSON string, or the call written as plain text in
the answer. Those are repaired here when they can be; agent.py then checks every call against the tool's schema."""
from __future__ import annotations

import json
import os
import re
import uuid

import httpx

from .llm import LLMError

DEFAULT_MODEL = "qwen3:8b"
LOCAL_RULES = """

## How to use tools
- To use a tool, make a real tool call. Never write tool calls or JSON in your answer, and never describe a call instead of making it.
- Only state results that a tool actually returned in this conversation. If no tool ran, nothing was changed; say so.
- If a tool result says ok=false, report the error as it is. If it reports invalid arguments, fix them and call the tool again.
- When the tools you need have run, stop calling tools and answer in plain text."""

_THINK = re.compile(r"<think>.*?(</think>|\Z)", re.S)
_TAGGED = re.compile(r"<tool_call>\s*(.*?)\s*(?:</tool_call>|\Z)", re.S)
_FENCED = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.S)


def default_base_url() -> str:
    url = os.environ.get("OLLAMA_BASE_URL") or os.environ.get("OLLAMA_HOST")
    if url:
        return (url if "://" in url else f"http://{url}").rstrip("/")
    return "http://host.docker.internal:11434" if os.path.exists("/.dockerenv") else "http://localhost:11434"


def _new_id() -> str:
    return f"ollama_{uuid.uuid4().hex[:12]}"


def _call_block(name, args) -> dict:
    """One tool_use block. Unusable arguments are flagged, not guessed; the agent sends the problem back to the model."""
    block = {"type": "tool_use", "id": _new_id(), "name": str(name or ""), "input": {}}
    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip() else {}
        except json.JSONDecodeError as e:
            block["malformed"] = f"arguments are not valid JSON ({e})"
            return block
    if args is None:
        args = {}
    if isinstance(args, dict):
        block["input"] = args
    else:
        block["malformed"] = f"arguments must be a JSON object, got {type(args).__name__}"
    return block


def calls_from_text(text: str, known: set[str]) -> tuple[list[dict], str]:
    """Recover tool calls written as text. Returns (calls, remaining text). Only names of real tools count, so ordinary JSON stays text."""
    calls, rest = [], text
    tagged = _TAGGED.findall(text)
    candidates = tagged or _FENCED.findall(text) or ([text.strip()] if text.strip().startswith("{") else [])
    for raw in candidates:
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as e:
            if tagged:             # clearly meant as a call: report it instead of passing broken JSON off as an answer
                calls.append({"type": "tool_use", "id": _new_id(), "name": "", "input": {}, "malformed": f"the tool call was not valid JSON ({e})"})
            continue
        if isinstance(obj, dict) and isinstance(obj.get("function"), dict):
            obj = obj["function"]
        if isinstance(obj, dict) and obj.get("name") in known:
            calls.append(_call_block(obj["name"], obj.get("arguments", obj.get("parameters", {}))))
    if calls:
        rest = _FENCED.sub("", _TAGGED.sub("", text)).strip()
        if rest.startswith("{"):
            rest = ""
    return calls, rest


def to_ollama_messages(system: str, messages: list[dict], max_tool_chars: int, keep_turns: int) -> list[dict]:
    """Anthropic-style history -> Ollama messages. Keeps the last few turns and shortens old tool results, so the context holds."""
    starts = [i for i, m in enumerate(messages) if m["role"] == "user" and isinstance(m["content"], str)]
    first = starts[-keep_turns] if len(starts) > keep_turns else 0
    current = starts[-1] if starts else 0
    out, names = [{"role": "system", "content": system}], {}
    for i, m in enumerate(messages[first:], first):
        c = m["content"]
        if isinstance(c, str):
            out.append({"role": m["role"], "content": c})
        elif m["role"] == "assistant":
            msg = {"role": "assistant", "content": "\n".join(b["text"] for b in c if b["type"] == "text")}
            uses = [b for b in c if b["type"] == "tool_use"]
            if uses:
                names.update({b["id"]: b["name"] for b in uses})
                msg["tool_calls"] = [{"type": "function", "function": {"name": b["name"], "arguments": b["input"]}} for b in uses]
            out.append(msg)
        else:
            for b in c:
                if b.get("type") == "tool_result":
                    limit = max_tool_chars if i >= current else min(800, max_tool_chars)
                    out.append({"role": "tool", "tool_name": names.get(b["tool_use_id"], ""), "content": str(b["content"])[:limit]})
    return out


def to_ollama_tools(tools: list[dict]) -> list[dict]:
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["input_schema"]}} for t in tools]


class OllamaLLM:
    def __init__(self, model: str | None = None, base_url: str | None = None, timeout_s: float | None = None, transport=None):
        e = os.environ
        self.model = model or e.get("OLLAMA_MODEL") or DEFAULT_MODEL
        self.base_url = (base_url or default_base_url()).rstrip("/")
        self.num_ctx = int(e.get("OLLAMA_NUM_CTX", "16384"))
        self.max_tool_chars = int(e.get("OLLAMA_MAX_TOOL_CHARS", "6000"))
        self.keep_turns = int(e.get("OLLAMA_KEEP_TURNS", "3"))
        self.timeout = httpx.Timeout(float(timeout_s or e.get("OLLAMA_TIMEOUT_S", "300")), connect=5.0)
        self.name = f"ollama/{self.model}"
        self._transport = transport               # injected by tests
        self._think_supported = True

    # ------------------------------------------------------------------ http
    def _hint(self) -> str:
        return (f"Cannot reach Ollama at {self.base_url}. Check that it is running (systemctl status ollama). From inside Docker, Ollama must also listen "
                "beyond localhost: see docs/ollama_setup.md, or run scripts/setup_ollama_host.sh. To work without it, use --provider mock.")

    async def _post(self, path: str, payload: dict) -> httpx.Response:
        try:
            async with httpx.AsyncClient(timeout=self.timeout, transport=self._transport) as c:
                return await c.post(self.base_url + path, json=payload)
        except httpx.TimeoutException as e:
            raise LLMError(f"Ollama did not answer within the timeout at {self.base_url} ({type(e).__name__}). The model may still be loading or too slow "
                           "for this machine; raise OLLAMA_TIMEOUT_S or use a smaller model.") from e
        except httpx.HTTPError as e:
            raise LLMError(f"{self._hint()} ({type(e).__name__})") from e

    def _error_text(self, r: httpx.Response) -> str:
        try:
            return str(r.json().get("error", r.text))
        except ValueError:
            return r.text[:300]

    def _raise_for(self, r: httpx.Response) -> None:
        msg = self._error_text(r)
        if r.status_code == 404:
            raise LLMError(f"Ollama does not have the model '{self.model}'. Install it with: ollama pull {self.model}  ({msg})")
        if "does not support tools" in msg:
            raise LLMError(f"Model '{self.model}' does not support tool calling, which NetAssist requires. Use a tool-capable model such as {DEFAULT_MODEL}.")
        raise LLMError(f"Ollama returned HTTP {r.status_code}: {msg}")

    async def preflight(self) -> None:
        """Checks the server, the model and its tool support before the assistant starts."""
        r = await self._post("/api/show", {"model": self.model})
        if r.status_code != 200:
            self._raise_for(r)
        caps = r.json().get("capabilities")
        if caps is not None and "tools" not in caps:        # older Ollama versions omit the field
            raise LLMError(f"Model '{self.model}' does not support tool calling (capabilities: {caps}). Use a tool-capable model such as {DEFAULT_MODEL}.")

    # ------------------------------------------------------------------ chat
    async def acomplete(self, system, messages, tools):
        payload = {"model": self.model, "stream": False, "keep_alive": "30m",
                   "messages": to_ollama_messages(system + LOCAL_RULES, messages, self.max_tool_chars, self.keep_turns),
                   "tools": to_ollama_tools(tools), "options": {"temperature": 0, "num_ctx": self.num_ctx}}
        if self._think_supported:
            payload["think"] = False                        # the reasoning trace only costs time here
        r = await self._post("/api/chat", payload)
        if r.status_code == 400 and "think" in self._error_text(r).lower():
            self._think_supported = False
            payload.pop("think")
            r = await self._post("/api/chat", payload)
        if r.status_code != 200:
            self._raise_for(r)
        try:
            data = r.json()
            msg = data["message"]
        except (ValueError, KeyError, TypeError) as e:
            raise LLMError(f"Ollama sent a response NetAssist could not read: {r.text[:200]}") from e
        if data.get("done_reason") == "length" and not msg.get("tool_calls"):
            raise LLMError(f"The model ran out of context or output space. Raise OLLAMA_NUM_CTX (now {self.num_ctx}) if your machine has the memory for it.")
        return self._to_blocks(msg, {t["name"] for t in tools})

    @staticmethod
    def _to_blocks(msg: dict, known: set[str]) -> list[dict]:
        text = _THINK.sub("", msg.get("content") or "").strip()
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = (tc or {}).get("function") or {}
            calls.append(_call_block(fn.get("name"), fn.get("arguments")))
        if not calls and text:
            calls, text = calls_from_text(text, known)
        return ([{"type": "text", "text": text}] if text else []) + calls
