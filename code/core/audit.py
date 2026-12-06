"""Structured audit log (JSON lines). Every request, decision, command and rollback is recorded."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path


class Audit:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def log(self, event: str, **data) -> dict:
        rec = {"ts": round(time.time(), 3), "event": event, **data}
        with self._lock, self.path.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")
        return rec

    def tail(self, n: int = 50, event: str | None = None) -> list[dict]:
        if not self.path.exists():
            return []
        lines = self.path.read_text().splitlines()
        recs = []
        for ln in lines:
            try:
                recs.append(json.loads(ln))
            except json.JSONDecodeError:
                continue
        if event:
            recs = [r for r in recs if r.get("event") == event]
        return recs[-n:]
