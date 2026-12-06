"""Baseline of normal traffic, learned during a quiet period and stored in state/baseline.json."""
from __future__ import annotations

import json
import statistics
from pathlib import Path

KEYS = ["total_pps", "udp_pps", "tcp_pps", "icmp_pps", "interface_rx_mbit", "interface_tx_mbit"]
DEFAULT = {"total_pps": 30.0, "udp_pps": 10.0, "tcp_pps": 20.0, "icmp_pps": 1.0, "interface_rx_mbit": 0.2, "interface_tx_mbit": 0.1}


class Baseline:
    def __init__(self, path: Path):
        self.path = Path(path)

    def load(self) -> dict:
        try:
            return json.loads(self.path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {**DEFAULT, "learned": False}

    def learn(self, samples: list[dict]) -> dict:
        out = {k: round(statistics.mean(s[k] for s in samples), 2) for k in KEYS}
        out["std_total_pps"] = round(statistics.pstdev(s["total_pps"] for s in samples), 2) if len(samples) > 1 else 0.0
        out["samples"] = len(samples)
        out["learned"] = True
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(out, indent=2))
        return out
