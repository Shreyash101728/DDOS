"""snapshot -> apply -> validate -> commit | rollback, with a change window (auto-revert dead-man switch).
All mutating tools go through TransactionManager.execute()."""
from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class Plan:
    describe: str
    commands: list[str]
    apply: Callable[[str], dict]                       # apply(change_id) -> info about what was done
    inverse: Callable[[dict, dict], list[dict]]        # (applied, pre_state) -> inverse operations
    goal: Callable[[dict], list[dict]] | None = None   # extra goal-specific checks (list of check dicts)
    ctx: dict = field(default_factory=dict)            # context for validation (e.g. limit_mbit)
    expires_in: float | None = None                    # seconds until the change removes itself
    noop_reason: str | None = None                     # set when an equivalent change already exists


class TransactionManager:
    def __init__(self, rt):
        self.rt = rt
        self.lock = threading.RLock()
        self.window_file = rt.settings.state_dir / "window.json"
        self._timer: threading.Timer | None = None
        self._recover_window()

    # ------------------------------------------------------------------ snapshots
    def pre_state(self) -> dict:
        ifaces = sorted(set(self.rt.policy.policy.managed_interfaces) | set(self.rt.tc.state()))
        return {"firewall": self.rt.fw.snapshot(), "tc": self.rt.tc.snapshot(), "tc_kernel": self.rt.tc.kernel_summary(ifaces)}

    def restore_state(self, state: dict) -> None:
        self.rt.fw.restore(state["firewall"])
        self.rt.tc.restore(state["tc"])

    # ------------------------------------------------------------------ execute
    def execute(self, tool: str, params: dict, plan: Plan, decision, profile: str | None) -> dict:
        rt = self.rt
        with self.lock:
            t0 = time.time()
            change_id = rt.ledger.new_id()
            pre = self.pre_state()
            try:
                snap_id = rt.backups.create(change_id, pre["firewall"], pre["tc"])
            except Exception as e:  # noqa: BLE001  - no snapshot, no change
                rt.audit.log("change_refused", change_id=change_id, tool=tool, reason=f"snapshot failed: {e}")
                return {"ok": False, "error": f"snapshot failed ({e}); change refused", "change_id": change_id, "rollback": {"available": False}}
            baseline = None
            if profile:
                try:
                    baseline = rt.suite.run(profile, ctx=plan.ctx)["measurements"]
                except Exception as e:  # noqa: BLE001
                    rt.audit.log("baseline_failed", change_id=change_id, error=str(e))
            try:
                applied = plan.apply(change_id)
            except Exception as e:  # noqa: BLE001 - partial application: put everything back
                self.restore_state(pre)
                rt.ledger.append({"change_id": change_id, "tool": tool, "params": params, "status": "failed", "snapshot_id": snap_id, "error": str(e)})
                rt.audit.log("apply_failed", change_id=change_id, tool=tool, error=str(e))
                return {"ok": False, "error": f"apply failed: {e}", "change_id": change_id, "rolled_back": True,
                        "rollback": {"available": False, "restored_snapshot": snap_id}}
            apply_ms = round((time.time() - t0) * 1000, 1)
            window = self._active_window()
            entry = {"change_id": change_id, "tool": tool, "params": params, "snapshot_id": snap_id,
                     "inverse": plan.inverse(applied, pre), "status": "pending_window" if window else "active",
                     "expires_at": (time.time() + plan.expires_in) if plan.expires_in else None,
                     "window_id": window["id"] if window else None, "describe": plan.describe}
            rt.ledger.append(entry)
            rt.audit.log("change_applied", change_id=change_id, tool=tool, commands=plan.commands, apply_ms=apply_ms)
            if window:
                self._window_add(change_id)
            validation, ok = None, True
            t1 = time.time()
            if profile:
                validation = rt.suite.run(profile, baseline=baseline, ctx=plan.ctx)
                ok = validation["passed"]
            if plan.goal:
                extra = plan.goal(applied)
                validation = validation or {"profile": None, "passed": True, "checks": []}
                validation["checks"] = validation["checks"] + extra
                if not all(c["passed"] for c in extra):
                    ok = False
                validation["passed"] = ok
            validate_ms = round((time.time() - t1) * 1000, 1)
            rt.audit.log("validation", change_id=change_id, passed=ok, profile=profile, validate_ms=validate_ms,
                         failed=[c["name"] for c in (validation or {}).get("checks", []) if not c["passed"]])
            out = {"ok": ok, "change_id": change_id, "applied": {**applied, "commands": plan.commands}, "validation": validation,
                   "rollback": {"available": True, "snapshot": snap_id, "change_id": change_id}, "baseline_measurements": baseline,
                   "timing_ms": {"apply": apply_ms, "validate": validate_ms}, "in_change_window": bool(window)}
            if not ok:
                rb = self.rollback(change_id, verify_against=pre, reason="validation failed")
                out.update({"ok": False, "rolled_back": rb.get("ok", False), "rollback": rb,
                            "error": "validation failed; the change was rolled back automatically" if rb.get("ok") else f"validation failed and {rb.get('error')}"})
            return out

    # ------------------------------------------------------------------ rollback
    def _apply_inverse(self, op: dict) -> None:
        k = op["kind"]
        if k == "fw_delete_tag":
            self.rt.fw.delete_tag(op["tag"])
        elif k == "fw_reinsert":
            self.rt.fw.reinsert(op["items"])
        elif k == "fw_restore":
            self.rt.fw.restore(op["lines"])
        elif k == "tc_restore":
            self.rt.tc.restore(op["state"])
        elif k == "ledger_status":
            self.rt.ledger.update(op["change_id"], status=op["status"])
        else:
            raise ValueError(f"unknown inverse operation {k}")

    def rollback(self, change_id: str, verify_against: dict | None = None, reason: str = "requested") -> dict:
        rt = self.rt
        with self.lock:
            t0 = time.time()
            e = rt.ledger.get(change_id)
            if not e:
                return {"ok": False, "error": f"unknown change {change_id}"}
            if e["status"] not in ("active", "pending_window"):
                return {"ok": False, "error": f"change {change_id} is already {e['status']}"}
            try:
                for op in reversed(e["inverse"]):
                    self._apply_inverse(op)
            except Exception as ex:  # noqa: BLE001 - say so loudly; never pretend the old state is back
                rt.ledger.update(change_id, status="rollback_failed", rollback_error=str(ex))
                rt.audit.log("rollback_failed", change_id=change_id, reason=reason, error=str(ex))
                return {"ok": False, "change_id": change_id, "state_verified_identical": False,
                        "error": f"ROLLBACK FAILED: {ex}. Inspect with 'iptables -S NETASSIST' and 'tc qdisc show' on the server, or run scripts/reset_state.sh."}
            status = {"expired": "expired", "window expired": "reverted"}.get(reason, "rolled_back")
            rt.ledger.update(change_id, status=status, rollback_reason=reason)
            verified = None
            if verify_against is not None:
                verified = self.pre_state() == verify_against
                if not verified:                       # fall back to the full snapshot
                    self.restore_state(verify_against)
                    verified = self.pre_state() == verify_against
            rt.audit.log("rollback", change_id=change_id, reason=reason, verified=verified, ms=round((time.time() - t0) * 1000, 1))
            return {"ok": True, "change_id": change_id, "reason": reason, "state_verified_identical": verified,
                    "rollback_ms": round((time.time() - t0) * 1000, 1)}

    # ------------------------------------------------------------------ change window
    def _active_window(self) -> dict | None:
        try:
            w = json.loads(self.window_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return None
        return w if w["expires_at"] > time.time() else None

    def _window_add(self, change_id: str) -> None:
        w = json.loads(self.window_file.read_text())
        w["changes"].append(change_id)
        self.window_file.write_text(json.dumps(w))

    def begin_window(self, timeout_s: int) -> dict:
        with self.lock:
            if self._active_window():
                return {"ok": False, "error": "a change window is already open; confirm_change or wait for it to expire"}
            wid = f"win_{int(time.time())}"
            w = {"id": wid, "expires_at": time.time() + timeout_s, "changes": []}
            self.window_file.write_text(json.dumps(w))
            self._arm(timeout_s, wid)
            self.rt.audit.log("window_open", window_id=wid, timeout_s=timeout_s)
            return {"ok": True, "window_id": wid, "timeout_s": timeout_s,
                    "message": f"Changes made in the next {timeout_s}s revert automatically unless confirm_change is called."}

    def _arm(self, delay: float, wid: str) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = threading.Timer(delay, self._on_timeout, args=[wid])
        self._timer.daemon = True
        self._timer.start()

    def _on_timeout(self, wid: str) -> None:
        self.revert_window(wid)

    def revert_window(self, wid: str) -> dict:
        with self.lock:
            try:
                w = json.loads(self.window_file.read_text())
            except (FileNotFoundError, json.JSONDecodeError):
                return {"ok": False, "error": "no open window"}
            if w["id"] != wid:
                return {"ok": False, "error": "window id mismatch"}
            reverted = []
            for cid in reversed(w["changes"]):
                r = self.rollback(cid, reason="window expired")
                if r.get("ok"):
                    reverted.append(cid)
            self.window_file.unlink(missing_ok=True)
            self.rt.audit.log("window_reverted", window_id=wid, reverted=reverted)
            return {"ok": True, "reverted": reverted}

    def confirm_window(self) -> dict:
        with self.lock:
            w = self._active_window()
            if not w:
                return {"ok": False, "error": "no open change window (it may have expired and been reverted)"}
            if self._timer:
                self._timer.cancel()
            for cid in w["changes"]:
                self.rt.ledger.update(cid, status="active")
            self.window_file.unlink(missing_ok=True)
            self.rt.audit.log("window_confirmed", window_id=w["id"], changes=w["changes"])
            return {"ok": True, "window_id": w["id"], "committed": w["changes"]}

    def _recover_window(self) -> None:
        """After a restart: revert an expired window, or re-arm a live one."""
        try:
            w = json.loads(self.window_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return
        left = w["expires_at"] - time.time()
        if left <= 0:
            self.revert_window(w["id"])
        else:
            self._arm(left, w["id"])
