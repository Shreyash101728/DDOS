"""The shared secret that lets the agent program (not the LLM) call confirm_action after a human said yes.

Real lab: both containers read the same file, mounted from ~/netassist-secrets/confirm_secret (see README, "Secrets").
Simulated network (tests, --fake, make demo): there is no mounted file, so a random per-run secret is generated and kept in the
environment, where in-process servers and child processes see it. The server accepts that generated secret ONLY when its backend
is the simulation; a real server without the file refuses every confirmation."""
from __future__ import annotations

import hmac
import os
import secrets

DEFAULT_FILE = "/run/secrets/netassist_confirm_secret"
SIM_ENV = "NETASSIST_CONFIRM_SECRET_SIM"


def secret_file() -> str:
    return os.environ.get("NETASSIST_CONFIRM_SECRET_FILE", DEFAULT_FILE)


def file_secret() -> str | None:
    """The mounted secret, or None if it is missing, empty or not a file (Docker creates a DIRECTORY when the source is missing)."""
    try:
        with open(secret_file(), encoding="utf-8") as f:
            s = f.read().strip()
    except OSError:
        return None
    return s or None


def simulation_secret() -> str:
    s = os.environ.get(SIM_ENV)
    if not s:
        s = secrets.token_urlsafe(32)
        os.environ[SIM_ENV] = s
    return s


def client_secret() -> str:
    return file_secret() or simulation_secret()


def matches(given, expected: str) -> bool:
    return isinstance(given, str) and bool(given) and hmac.compare_digest(given.encode(), expected.encode())
