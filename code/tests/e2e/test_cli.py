"""The CLI as a user runs it: a real process, typed input, exit codes."""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def cli(*args, stdin="exit\n", tmp=None, **env):
    e = {**os.environ, "PYTHONPATH": str(ROOT), "NETASSIST_STATE": str(tmp / "s"), "NETASSIST_LOGS": str(tmp / "l"), **env}
    e.pop("ANTHROPIC_API_KEY", None) if "ANTHROPIC_API_KEY" not in env else None
    return subprocess.run([sys.executable, "-m", "agent.cli", *args], input=stdin, capture_output=True, text=True, timeout=90, env=e, cwd=tmp)


def test_offline_session_works_end_to_end(tmp_path):
    r = cli("--fake", "--mock", tmp=tmp_path, stdin="Limit this server to 20 Mbps\nShow bandwidth configuration\nBlock traffic from 172.30.0.66\nUnblock 172.30.0.66\nList backups\nexit\n")
    assert r.returncode == 0, r.stderr
    for want in ("Verified: kernel has tbf rate 20 Mbit/s", "Enforced by the kernel: Yes", "Blocked inbound", "Unblocked 172.30.0.66/32", "backup(s)"):
        assert want in r.stdout, r.stdout


def test_ollama_down_gives_instructions_and_exit_code_2(tmp_path):
    r = cli("--fake", "--provider", "ollama", tmp=tmp_path, OLLAMA_BASE_URL="http://127.0.0.1:9")
    assert r.returncode == 2 and "Cannot reach Ollama" in r.stderr and "Traceback" not in r.stderr


def test_placeholder_key_is_explained_not_a_traceback(tmp_path):
    r = cli("--fake", "--provider", "anthropic", tmp=tmp_path, ANTHROPIC_API_KEY="sk-ant-...")
    assert r.returncode == 2 and "placeholder" in r.stderr and "Traceback" not in r.stderr


def test_unreachable_mcp_server_gives_exit_code_3(tmp_path):
    r = cli("--mock", "--server", "http://127.0.0.1:9/mcp", tmp=tmp_path)
    assert r.returncode == 3 and "Cannot reach the MCP server" in r.stderr and "Traceback" not in r.stderr
