"""Persistent state: change ledger (forward + inverse operations) and snapshot store."""
from __future__ import annotations

import hashlib
import json
import threading
import time
from datetime import datetime
from pathlib import Path


class Ledger:
    """Append-only JSON-lines; later 'update' records are folded into the entry they refer to."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _records(self) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for ln in self.path.read_text().splitlines():
            try:
                out.append(json.loads(ln))
            except json.JSONDecodeError:
                pass
        return out

    def new_id(self) -> str:
        n = sum(1 for r in self._records() if "update" not in r) + 1
        return f"chg_{datetime.now().strftime('%Y%m%d')}_{n:04d}"

    def _write(self, rec: dict) -> None:
        with self._lock, self.path.open("a") as f:
            f.write(json.dumps(rec, default=str) + "\n")

    def append(self, entry: dict) -> None:
        self._write({"ts": round(time.time(), 3), **entry})

    def update(self, change_id: str, **fields) -> None:
        self._write({"change_id": change_id, "update": fields, "ts": round(time.time(), 3)})

    def all(self) -> list[dict]:
        entries: dict[str, dict] = {}
        for r in self._records():
            cid = r.get("change_id")
            if "update" in r:
                if cid in entries:
                    entries[cid].update(r["update"])
            elif cid:
                entries[cid] = dict(r)
        return list(entries.values())

    def get(self, change_id: str) -> dict | None:
        return next((e for e in self.all() if e["change_id"] == change_id), None)

    def last_active(self) -> dict | None:
        act = [e for e in self.all() if e.get("status") in ("active", "pending_window") and e.get("inverse")]
        return act[-1] if act else None


class BackupStore:
    def __init__(self, directory: Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _sum(payload: dict) -> str:
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()

    def create(self, label: str, firewall: list[str], tc: dict) -> str:
        n = len(list(self.dir.glob("snap_*.json"))) + 1
        sid = f"snap_{n:04d}"
        payload = {"id": sid, "label": label, "created": round(time.time(), 3), "firewall": firewall, "tc": tc}
        payload["checksum"] = self._sum({k: v for k, v in payload.items() if k != "checksum"})
        tmp = self.dir / f".{sid}.tmp"
        tmp.write_text(json.dumps(payload, indent=2))
        tmp.replace(self.dir / f"{sid}.json")        # atomic; if this fails the caller refuses to change anything
        return sid

    def load(self, sid: str) -> dict:
        if not sid.startswith("snap_") or not sid[5:].isdigit():   # only snapshot IDs, never arbitrary paths
            raise ValueError(f"invalid snapshot id: {sid!r}")
        p = self.dir / f"{sid}.json"
        if not p.exists():
            raise FileNotFoundError(f"snapshot {sid} not found")
        data = json.loads(p.read_text())
        if data.get("checksum") != self._sum({k: v for k, v in data.items() if k != "checksum"}):
            raise ValueError(f"snapshot {sid} failed its integrity check")
        return data

    def list(self) -> list[dict]:
        out = []
        for p in sorted(self.dir.glob("snap_*.json")):
            d = json.loads(p.read_text())
            out.append({"id": d["id"], "label": d["label"], "created": d["created"], "firewall_rules": len(d["firewall"]), "tc_interfaces": list(d["tc"])})
        return out
