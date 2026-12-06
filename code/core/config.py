"""Runtime settings, read from environment variables (see .env.example)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHAIN = "NETASSIST"
BASE_TAG = "netassist:base"


@dataclass
class Settings:
    root: Path = ROOT
    rules_dir: Path = ROOT / "rules"
    state_dir: Path = ROOT / "state"
    log_dir: Path = ROOT / "logs"
    backend: str = "real"                 # real | fake
    iface: str = "eth0"
    link_mbit: float = 1000.0             # nominal link speed (Docker veth has no real speed)
    server_ip: str = "172.30.0.10"
    client_ip: str = "172.30.0.20"
    probe_port: int = 9000
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls, **overrides) -> "Settings":
        e = os.environ
        s = cls(
            rules_dir=Path(e.get("NETASSIST_RULES", ROOT / "rules")),
            state_dir=Path(e.get("NETASSIST_STATE", ROOT / "state")),
            log_dir=Path(e.get("NETASSIST_LOGS", ROOT / "logs")),
            backend=e.get("NETASSIST_BACKEND", "real"),
            iface=e.get("NETASSIST_IFACE", "eth0"),
            link_mbit=float(e.get("NETASSIST_LINK_MBIT", "1000")),
            server_ip=e.get("NETASSIST_SERVER_IP", "172.30.0.10"),
            client_ip=e.get("NETASSIST_CLIENT_IP", "172.30.0.20"),
            probe_port=int(e.get("NETASSIST_PROBE_PORT", "9000")),
        )
        for k, v in overrides.items():
            setattr(s, k, v)
        # A simulated run must never share files with the real server: state/ is bind-mounted into the lab, so simulated
        # changes would otherwise appear as if they were applied to the kernel.
        if s.backend == "fake":
            if "state_dir" not in overrides and "NETASSIST_STATE" not in e:
                s.state_dir = ROOT / "state" / "fake"
            if "log_dir" not in overrides and "NETASSIST_LOGS" not in e:
                s.log_dir = ROOT / "logs" / "fake"
        return s
