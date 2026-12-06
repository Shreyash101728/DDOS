"""The assistant loop: user text -> LLM -> MCP tool calls -> results -> LLM ... -> final explanation.

Human confirmation is implemented HERE, in program code, not by the LLM: when a tool reports needs_confirmation, the
agent strips the token, shows the preview to the person, and only on 'yes' calls confirm_action itself.

Every call the model proposes is checked against the tool's schema before it reaches the MCP server. A bad call is returned to the
model as a tool error so it can correct itself. The policy engine in the server remains the authority on what is allowed."""
from __future__ import annotations

import asyncio
import datetime
import difflib
import json
import re
from pathlib import Path
from typing import Awaitable, Callable

from .llm import LLMError
from .mcp_client import McpClient
from .render import render_result

SYSTEM_PROMPT = (Path(__file__).parent / "prompts" / "system_prompt.md").read_text()
READ_ONLY_PREFIXES = ("get_", "list_", "check_", "ping_", "iperf_", "run_validation", "detect_", "evaluate_", "learn_", "create_backup")
MAX_BAD_CALLS = 3            # invalid calls in one turn before giving up
MAX_SAME_CALL = 2            # identical calls in one turn before telling the model to move on
_CLAIM = re.compile(r"\b(blocked|unblocked|allowed|limited|applied|removed|rolled back|configured|enabled|disabled|has been|have been|successfully)\b", re.I)


def _types(schema: dict) -> set[str]:
    if "type" in schema:
        t = schema["type"]
        return set(t) if isinstance(t, list) else {t}
    out: set[str] = set()
    for alt in schema.get("anyOf", []) + schema.get("oneOf", []):
        out |= _types(alt)
    return out


def _coerce(value, schema: dict):
    """Returns (value, error). Repairs only unambiguous type slips such as "20" for a number; never invents a value."""
    types = _types(schema)
    if not types or value is None and "null" in types:
        return value, None
    if isinstance(value, bool):
        if "boolean" in types:
            return value, None
    elif isinstance(value, (int, float)):
        if "integer" in types and float(value).is_integer():
            return int(value), None
        if "number" in types:
            return value, None
        if "string" in types:
            return str(value), None
    elif isinstance(value, str):
        if "string" in types:
            return value, None
        v = value.strip()
        if "boolean" in types and v.lower() in ("true", "false"):
            return v.lower() == "true", None
        if "integer" in types and re.fullmatch(r"[+-]?\d+", v):
            return int(v), None
        if "number" in types and re.fullmatch(r"[+-]?\d+(\.\d+)?", v):
            return float(v), None
        if types & {"array", "object"}:
            try:
                parsed = json.loads(v)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, list) and "array" in types or isinstance(parsed, dict) and "object" in types:
                return parsed, None
    elif isinstance(value, list) and "array" in types or isinstance(value, dict) and "object" in types:
        return value, None
    return value, f"expected {' or '.join(sorted(types - {'null'}))}, got {json.dumps(value)[:60]}"


def check_call(name: str, args, tools: dict[str, dict]) -> tuple[dict, str | None]:
    """Validates one proposed call against the tool list. Returns (clean arguments, error message or None)."""
    if name not in tools:
        near = difflib.get_close_matches(name, tools, n=3, cutoff=0.5)
        return {}, f"unknown tool '{name}'." + (f" Did you mean: {', '.join(near)}?" if near else " Use only the tools provided.")
    if not isinstance(args, dict):
        return {}, f"arguments for {name} must be a JSON object"
    schema = tools[name].get("input_schema") or {}
    props, required = schema.get("properties", {}), schema.get("required", [])
    args = {k: v for k, v in args.items() if v is not None or k in required}       # null means "not given" for optional parameters
    unknown = sorted(set(args) - set(props))
    if unknown:
        return {}, f"{name} has no parameter {', '.join(unknown)}. Its parameters are: {', '.join(props) or 'none'}."
    missing = [k for k in required if k not in args]
    if missing:
        return {}, f"{name} is missing the required parameter {', '.join(missing)}. Do not guess it: look it up with a tool or ask the administrator."
    clean, problems = {}, []
    for k, v in args.items():
        clean[k], err = _coerce(v, props[k])
        if err:
            problems.append(f"{k}: {err}")
    return clean, ("invalid arguments for " + name + ": " + "; ".join(problems)) if problems else None


class Agent:
    def __init__(self, mcp: McpClient, llm, confirm: Callable[[dict], Awaitable[bool]], max_iters: int = 10,
                 on_tool: Callable[[str, dict, dict], None] | None = None):
        self.mcp, self.llm, self.confirm, self.max_iters, self.on_tool = mcp, llm, confirm, max_iters, on_tool
        self.messages: list[dict] = []
        self.tools: list[dict] | None = None
        self.trace: list[dict] = []          # (tool, args, result) of the last turn, for tests/reports
        self.in_flight: str | None = None    # tool whose call is on the wire right now (for an honest cancel message)

    @staticmethod
    def system_prompt() -> str:
        """The date is added because the model has no clock (it answered '30 October 2023'). Only the DAY is included: the system
        prompt sits in front of the tool schemas, so a value changing every minute would defeat Ollama's prompt cache."""
        today = datetime.datetime.now().astimezone()
        return SYSTEM_PROMPT + f"\n\nToday's date (server clock): {today:%A %d %B %Y}, time zone {today:%Z}. You have no other clock."

    def cancel_note(self) -> str:
        """What to tell the administrator after Ctrl+C: what already ran, and whether a change may be half done."""
        parts = []
        done = self._executed_lines()
        if done:
            parts.append("These steps had already finished:\n" + "\n".join(done))
        if self.in_flight and not self.in_flight.startswith(READ_ONLY_PREFIXES):
            parts.append(f"{self.in_flight} was running when you cancelled and may have taken effect on the server. "
                         "Check with 'show the firewall rules' or 'show the bandwidth configuration' before retrying.")
        return "\n".join(parts)

    async def _handle_call(self, name: str, args: dict) -> dict:
        self.in_flight = name
        result = await self.mcp.call(name, args)
        self.in_flight = None
        if result.get("needs_confirmation") and result.get("confirmation_token"):
            token = result.pop("confirmation_token")
            if await self.confirm(result):
                self.in_flight = name
                result = {"user_approved": True, **await self.mcp.call("confirm_action", {"token": token})}
                self.in_flight = None
            else:
                result = {"ok": False, "declined_by_user": True, "message": "The administrator declined; nothing was changed."}
        self.trace.append({"tool": name, "args": args, "result": result})
        if self.on_tool:
            self.on_tool(name, args, result)
        return result

    def _executed_lines(self) -> list[str]:
        """What the tools really did this turn, rendered by program code from their results rather than by the model."""
        lines = []
        for t in self.trace:
            if t["tool"].startswith(READ_ONLY_PREFIXES):
                continue
            try:
                lines.append(f"- {t['tool']}: {render_result(t['tool'], t['result'])}")
            except (KeyError, TypeError, ValueError, AttributeError):
                lines.append(f"- {t['tool']}: ok={t['result'].get('ok')}")
        return lines

    def _finish(self, text: str) -> str:
        if getattr(self.llm, "name", "") == "mock-offline":        # the offline interpreter already prints rendered results
            return text
        lines = self._executed_lines()
        if lines:
            text = (text + "\n\n" if text else "") + "Tool results (from the server, not the model):\n" + "\n".join(lines)
        elif not self.trace and _CLAIM.search(text):
            text += "\n\n[Note: no tool ran during this request, so nothing on the network was changed or measured.]"
        elif not text and self.trace:
            text = "\n".join(self._summary_of_reads())
        return text or "The model returned an empty answer and no tool ran; nothing was changed."

    def _summary_of_reads(self) -> list[str]:
        out = []
        for t in self.trace[-3:]:
            try:
                out.append(render_result(t["tool"], t["result"]))
            except (KeyError, TypeError, ValueError, AttributeError):
                out.append(f"{t['tool']}: {json.dumps(t['result'], default=str)[:300]}")
        return out

    async def run_turn(self, user_text: str) -> str:
        start = len(self.messages)
        self.trace, self.in_flight = [], None
        try:
            if self.tools is None:
                self.tools = await self.mcp.llm_tools()
            self.messages.append({"role": "user", "content": user_text})
            return await self._loop()
        except LLMError as e:
            done = self._executed_lines()
            del self.messages[start:]                               # keep the history valid for the next request
            msg = f"The assistant could not finish because the LLM failed: {e}"
            if done:
                msg += "\nThese tool steps had already run:\n" + "\n".join(done)
                self.messages += [{"role": "user", "content": user_text}, {"role": "assistant", "content": [{"type": "text", "text": msg}]}]
            else:
                msg += "\nNo tool ran, so nothing was changed."
            return msg
        except asyncio.CancelledError:                              # Ctrl+C in the CLI: keep the history valid, record what ran
            del self.messages[start:]
            note = self.cancel_note()
            if note:
                self.messages += [{"role": "user", "content": user_text},
                                  {"role": "assistant", "content": [{"type": "text", "text": "The administrator cancelled this request. " + note}]}]
            raise

    async def _loop(self) -> str:
        by_name = {t["name"]: t for t in self.tools}
        bad, seen = 0, {}
        for _ in range(self.max_iters):
            blocks = await self.llm.acomplete(self.system_prompt(), self.messages, self.tools)
            visible = [{k: v for k, v in b.items() if k != "malformed"} for b in blocks]
            self.messages.append({"role": "assistant", "content": visible})
            calls = [b for b in blocks if b["type"] == "tool_use"]
            if not calls:
                return self._finish("\n".join(b["text"] for b in blocks if b["type"] == "text").strip())
            results = []
            for c in calls:
                args, err = ({}, c["malformed"]) if c.get("malformed") else check_call(c["name"], c["input"], by_name)
                if not err:
                    key = c["name"] + json.dumps(args, sort_keys=True, default=str)
                    seen[key] = seen.get(key, 0) + 1
                    if seen[key] > MAX_SAME_CALL:
                        err = f"you already called {c['name']} with these arguments {MAX_SAME_CALL} times. Use the results you have and answer the administrator."
                if err:
                    bad += 1
                    self.trace.append({"tool": "invalid_call", "args": {"name": c["name"], "input": c["input"]}, "result": {"ok": False, "error": err}})
                    results.append({"type": "tool_result", "tool_use_id": c["id"], "is_error": True,
                                    "content": json.dumps({"ok": False, "error": err, "nothing_was_executed": True})})
                    continue
                r = await self._handle_call(c["name"], args)
                results.append({"type": "tool_result", "tool_use_id": c["id"], "content": json.dumps(r, default=str)[:12000]})
            self.messages.append({"role": "user", "content": results})
            if bad >= MAX_BAD_CALLS:
                last = next(t["result"]["error"] for t in reversed(self.trace) if t["tool"] == "invalid_call")
                return self._finish(f"I stopped: the model produced {bad} invalid tool calls (last problem: {last}). "
                                    "Invalid calls are never executed. Try rephrasing the request.")
        return self._finish("I stopped after reaching the maximum number of tool steps. Nothing further was changed; here is where things stand: " +
                            "; ".join(self._summary_of_reads()))
