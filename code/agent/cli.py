"""Terminal assistant.

  python -m agent.cli                                              # inside the agent container: real lab, Ollama
  python -m agent.cli --server http://172.30.0.10:8000/mcp         # explicit MCP server
  python -m agent.cli --provider anthropic                         # or: ollama | mock (also NETASSIST_LLM_PROVIDER)
  python -m agent.cli --model qwen3:8b                             # or: OLLAMA_MODEL / NETASSIST_MODEL
  python -m agent.cli --fake                                       # no root needed: simulated network, in-process server
  python -m agent.cli --fake --mock                                # fully offline

Keys: Ctrl+C while a request runs cancels that request and returns to the prompt; Ctrl+C at the prompt (or 'exit', or Ctrl+D) quits.
Anything typed while the assistant is working is discarded, so it is never sent as a new request by accident.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import signal
import sys
import threading
import time

import httpx

_TTY = sys.stdin.isatty() and sys.stdout.isatty()


# ----------------------------------------------------------------------------- terminal helpers
class Terminal:
    """Echo control and type-ahead flushing. Every call is a no-op when stdin is not a terminal (pipes, tests)."""

    def __init__(self):
        self.saved = None
        if _TTY:
            try:
                import termios
                self.saved = termios.tcgetattr(sys.stdin.fileno())
            except Exception:  # noqa: BLE001
                self.saved = None

    def echo(self, on: bool) -> None:
        if self.saved is None:
            return
        import termios
        attrs = termios.tcgetattr(sys.stdin.fileno())
        attrs[3] = (attrs[3] | termios.ECHO) if on else (attrs[3] & ~termios.ECHO)
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSANOW, attrs)

    def flush_typeahead(self) -> None:
        if self.saved is None:
            return
        import termios
        termios.tcflush(sys.stdin.fileno(), termios.TCIFLUSH)

    def restore(self) -> None:
        if self.saved is None:
            return
        import termios
        termios.tcsetattr(sys.stdin.fileno(), termios.TCSANOW, self.saved)


async def ainput(prompt: str) -> str:
    """input() in a DAEMON thread. asyncio.to_thread uses the default executor, whose threads Python joins at exit:
    a thread still blocked in input() kept the program alive for 300 s after Ctrl+C."""
    loop = asyncio.get_running_loop()
    fut = loop.create_future()

    def deliver(value, exc):
        if not fut.done():
            if exc is not None:
                fut.set_exception(exc)
            else:
                fut.set_result(value)

    def worker():
        try:
            v = input(prompt)
        except BaseException as e:  # noqa: BLE001  - EOF and friends end the session cleanly
            loop.call_soon_threadsafe(deliver, None, e if isinstance(e, Exception) else EOFError())
        else:
            loop.call_soon_threadsafe(deliver, v, None)

    threading.Thread(target=worker, daemon=True).start()
    return await fut


class Status:
    """'working... 12s' on one line while a request runs, so a slow model on the CPU does not look frozen."""

    def __init__(self):
        self.task: asyncio.Task | None = None
        self.shown = False

    async def _tick(self, t0: float):
        while True:
            await asyncio.sleep(1)
            sys.stdout.write(f"\r  working... {time.time() - t0:.0f}s (Ctrl+C cancels)")
            sys.stdout.flush()
            self.shown = True

    def start(self):
        if _TTY:
            self.task = asyncio.ensure_future(self._tick(time.time()))

    def clear(self):
        if self.shown:
            sys.stdout.write("\r\033[K")
            sys.stdout.flush()
            self.shown = False

    def stop(self):
        if self.task:
            self.task.cancel()
            self.task = None
        self.clear()


# ----------------------------------------------------------------------------- main loop
async def amain(args) -> int:
    from agent.providers import load_dotenv
    load_dotenv()
    if args.fake:
        os.environ["NETASSIST_BACKEND"] = "fake"
    from agent.agent import Agent
    from agent.llm import LLMError
    from agent.mcp_client import McpClient
    from agent.providers import create_llm

    target = args.server or os.environ.get("NETASSIST_MCP_URL") or "stdio"
    if args.fake:
        target = args.server
        if not target:
            from mcp_server.server import mcp
            target = mcp                                   # in-process

    try:
        llm = create_llm("mock" if args.mock else args.provider, args.model)
        await llm.preflight()
    except LLMError as e:
        print(f"LLM not available: {e}", file=sys.stderr)
        return 2
    if getattr(llm, "name", "") == "mock-offline":
        print("[offline mode: using the built-in command interpreter, not an LLM]")

    term, status = Terminal(), Status()

    async def confirm(result: dict) -> bool:
        status.clear()
        print("\n  ! Confirmation required:", result.get("message"))
        pv = result.get("preview") or {}
        print("    plan:", pv.get("describe"))
        for c in pv.get("commands", [])[:6]:
            print("      $", c)
        term.flush_typeahead()
        term.echo(True)
        try:
            ans = await ainput("    Apply this change? [y/N] ")
        except EOFError:
            ans = ""
        finally:
            term.echo(False)
        return ans.strip().lower() in ("y", "yes")

    def show(name, a, r):
        status.clear()
        brief = "ok" if r.get("ok") else ("needs confirmation" if r.get("needs_confirmation") else "not ok")
        print(f"  -> {name}({', '.join(f'{k}={v}' for k, v in a.items())})  [{brief}]")

    # Ctrl+C: cancel the running request, or quit when idle. Handled here instead of by asyncio.run, which would
    # cancel the whole program and print a traceback.
    loop = asyncio.get_running_loop()
    current: dict = {"turn": None, "prompt": None}
    quit_now = asyncio.Event()

    def on_sigint():
        t = current["turn"]
        if t is not None and not t.done():
            if t.cancelling():
                quit_now.set()                             # second Ctrl+C while cancelling: quit
            else:
                status.clear()
                print("\n  cancelling... (Ctrl+C again to quit)")
            t.cancel()
        else:
            quit_now.set()
            p = current["prompt"]
            if p is not None and not p.done():
                p.cancel()

    try:
        loop.add_signal_handler(signal.SIGINT, on_sigint)
    except (NotImplementedError, RuntimeError):            # not Unix / not the main thread: KeyboardInterrupt is caught in main()
        pass

    try:
        async with McpClient(target) as mcp:
            agent = Agent(mcp, llm, confirm, on_tool=show)
            where = "simulated network" if args.fake else target if isinstance(target, str) else "in-process server"
            print(f"NetAssist ready ({llm.name}, MCP: {where}). Type a request, or 'exit'. Ctrl+C cancels a running request.")
            while not quit_now.is_set():
                term.flush_typeahead()                     # drop anything typed while the last answer was being produced
                term.echo(True)
                current["prompt"] = asyncio.ensure_future(ainput("\nadmin> "))
                try:
                    text = await current["prompt"]
                except (EOFError, asyncio.CancelledError):
                    break
                finally:
                    current["prompt"] = None
                if text.strip().lower() in ("exit", "quit"):
                    break
                if not text.strip():
                    continue
                term.echo(False)                           # keys pressed while waiting are neither shown nor sent
                status.start()
                t0 = time.time()
                current["turn"] = asyncio.ensure_future(agent.run_turn(text))
                try:
                    answer = await current["turn"]
                    status.stop()
                    print(f"\n{answer}\n  ({time.time() - t0:.1f}s)")
                except asyncio.CancelledError:
                    status.stop()
                    note = agent.cancel_note()
                    print("  Request cancelled. " + (note or "No tool had run, so nothing was changed."))
                finally:
                    current["turn"] = None
                    term.echo(True)
    except (OSError, RuntimeError, httpx.HTTPError) as e:
        print(f"Cannot reach the MCP server at {target}: {e}\nIs the lab up? Try: make lab-up", file=sys.stderr)
        return 3
    finally:
        status.stop()
        term.restore()
        try:
            loop.remove_signal_handler(signal.SIGINT)
        except (NotImplementedError, RuntimeError, ValueError):
            pass
    print("Bye.")
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", help="MCP server URL, e.g. http://172.30.0.10:8000/mcp (default: NETASSIST_MCP_URL, else spawn locally over stdio)")
    ap.add_argument("--fake", action="store_true", help="use the simulated network (no root, in-process server)")
    ap.add_argument("--provider", choices=["ollama", "anthropic", "mock"], help="LLM provider (default: NETASSIST_LLM_PROVIDER, else ollama)")
    ap.add_argument("--model", help="model name for the chosen provider")
    ap.add_argument("--mock", action="store_true", help="same as --provider mock: the offline command interpreter")
    try:
        return asyncio.run(amain(ap.parse_args()))
    except KeyboardInterrupt:                              # only reached where the signal handler could not be installed
        print("\nBye.")
        return 130


if __name__ == "__main__":
    sys.exit(main())
