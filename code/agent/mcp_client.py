"""Thin MCP client wrapper (FastMCP Client). `target` may be a server object (in-process), an http(s) URL, or 'stdio'."""
from __future__ import annotations

import asyncio
import os
import sys
from urllib.parse import urlparse

from fastmcp import Client
from fastmcp.exceptions import ToolError

HIDDEN_TOOLS = {"confirm_action"}     # executed by the agent program after a human says yes; never offered to the LLM
CALL_TIMEOUT_S = float(os.environ.get("NETASSIST_TOOL_TIMEOUT_S", "180"))   # validation with iperf3 takes seconds, playbooks up to a minute


class McpClient:
    def __init__(self, target):
        self.target, self._c = target, None

    def _transport(self):
        if self.target == "stdio":
            from fastmcp.client.transports import StdioTransport
            return StdioTransport(command=sys.executable, args=["-m", "mcp_server.server"], env=dict(os.environ))
        return self.target

    async def __aenter__(self):
        self._c = Client(self._transport())
        await self._c.__aenter__()
        return self

    async def __aexit__(self, *a):
        await self._c.__aexit__(*a)

    async def _reconnect(self) -> bool:
        """After a server restart the old session is gone. Reconnect so the next request works."""
        try:
            try:
                await asyncio.wait_for(self._c.__aexit__(None, None, None), 5)
            except Exception:  # noqa: BLE001  - the old session is already broken
                pass
            self._c = Client(self._transport())
            await asyncio.wait_for(self._c.__aenter__(), 10)
            return True
        except Exception:  # noqa: BLE001
            return False

    async def _server_down(self) -> None:
        """Returns when the HTTP server has stopped accepting connections. A dead server would otherwise leave the call hanging."""
        u = urlparse(self.target if isinstance(self.target, str) else "")
        if not u.hostname:
            await asyncio.Event().wait()                   # in-process or stdio: nothing to watch
        misses = 0
        while misses < 2:
            await asyncio.sleep(3)
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(u.hostname, u.port or 80), 3)
                w.close()
                misses = 0
            except (OSError, asyncio.TimeoutError):
                misses += 1

    async def _call_watched(self, name, args):
        call = asyncio.ensure_future(self._c.call_tool(name, args))
        watch = asyncio.ensure_future(self._server_down())
        try:
            done, _ = await asyncio.wait({call, watch}, timeout=CALL_TIMEOUT_S, return_when=asyncio.FIRST_COMPLETED)
            if call in done:
                return call.result()
            raise ConnectionError("server stopped responding" if watch in done else f"no answer within {CALL_TIMEOUT_S:g} s")
        finally:
            watch.cancel()
            if not call.done():
                call.cancel()

    async def llm_tools(self) -> list[dict]:
        tools = await self._c.list_tools()
        return [{"name": t.name, "description": t.description or "", "input_schema": getattr(t, "input_schema", None) or t.inputSchema}
                for t in tools if t.name not in HIDDEN_TOOLS]

    async def call(self, name: str, args: dict | None = None) -> dict:
        args = args or {}

        if name == "confirm_action":
            from core.confirm_secret import client_secret
            args = {**args, "agent_secret": client_secret()}      # added here, never by the LLM (the tool is hidden from it)

        try:
            res = await self._call_watched(name, args)
        except ToolError as e:                # the server answered: schema validation errors etc.
            return {"ok": False, "error": f"tool call failed: {e}"}
        except Exception as e:  # noqa: BLE001  (connection lost). Never retried: the call may already have taken effect.
            back = await self._reconnect()
            return {"ok": False, "connection_lost": True, "reconnected": back,
                    "error": f"lost the connection to the MCP server during {name}: {e}. The call may or may not have taken effect; "
                             "check the current state before retrying." + ("" if back else " The server is still unreachable.")}
        sc = getattr(res, "structured_content", None)
        if isinstance(sc, dict):
            return sc.get("result", sc) if set(sc) == {"result"} and isinstance(sc["result"], dict) else sc
        data = getattr(res, "data", None)
        return data if isinstance(data, dict) else {"ok": True, "result": data}
