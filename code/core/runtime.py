"""Wires every component together. get_runtime() returns the process-wide instance."""
from __future__ import annotations

import logging

from firewall.iptables_wrapper import IptablesWrapper
from monitoring.baseline import Baseline
from traffic_control.tc_wrapper import TcWrapper
from validation.prober import FakeProber, RealProber
from validation.suite import ValidationSuite

from .audit import Audit
from .backend import FakeBackend, RealBackend
from .config import Settings
from .policy_engine import PolicyEngine
from .state import BackupStore, Ledger
from .transaction import TransactionManager

log = logging.getLogger("netassist")


class Runtime:
    def __init__(self, settings: Settings | None = None, backend=None, legit_traffic: bool = True):
        self.settings = s = settings or Settings.from_env()
        s.state_dir.mkdir(parents=True, exist_ok=True)
        s.log_dir.mkdir(parents=True, exist_ok=True)
        self.policy = PolicyEngine(s.rules_dir)            # raises PolicyError on an invalid policy
        self.audit = Audit(s.log_dir / "audit.jsonl")
        if backend is None:
            backend = FakeBackend(s.server_ip, s.client_ip, s.link_mbit, s.iface) if s.backend == "fake" else RealBackend()
        self.backend = backend
        if backend.name == "fake" and legit_traffic and not backend.flows:
            backend.add_legit_traffic()
        self.prober = FakeProber(backend) if backend.name == "fake" else RealProber(backend, s.probe_port)
        prot = self.policy.protected
        self.fw = IptablesWrapper(backend, {"ips": [i.model_dump() for i in prot.ips], "ports": [p.model_dump() for p in prot.ports]})
        self.tc = TcWrapper(backend, s.state_dir / "tc_state.json")
        self.ledger = Ledger(s.state_dir / "ledger.jsonl")
        self.backups = BackupStore(s.state_dir / "backups")
        self.baseline = Baseline(s.state_dir / "baseline.json")
        self.suite = ValidationSuite(self.policy.validation, self.prober)
        self.reconciled = self._reconcile()                # before the transaction manager recovers any open window
        self.tx = TransactionManager(self)
        from .services import Services
        self.services = Services(self)
        try:
            self.fw.ensure_chain()
        except Exception as e:  # noqa: BLE001
            log.warning("could not prepare the NETASSIST chain (need root/NET_ADMIN?): %s", e)
            self.audit.log("startup_warning", error=str(e))
        self.audit.log("startup", backend=backend.name, policy_hash=self.policy.policy_hash())


    # ------------------------------------------------------------------ kernel vs saved state
    def _reconcile(self) -> dict:
        """The kernel is the source of truth. iptables rules and qdiscs live in the network namespace and vanish when a container
        restarts, while state/ is bind-mounted and survives. Saved entries with no kernel counterpart are marked 'lost', never reported as active."""
        report = {"namespace_is_new": False, "lost_tc": [], "lost_changes": []}
        try:
            fresh = not self.fw.chain_exists()
            report["lost_tc"] = self.tc.reconcile()
            present = {r["tag"] for r in self.fw.list_rules()}
        except Exception as e:  # noqa: BLE001  - no tools/permissions yet: report it, do not guess
            self.audit.log("reconcile_skipped", error=str(e))
            return report
        report["namespace_is_new"] = fresh
        lost_ifaces = {x["interface"] for x in report["lost_tc"]}
        for e in self.ledger.all():
            if e.get("status") not in ("active", "pending_window"):
                continue
            params = e.get("params") or {}
            has_rule = e.get("tool") in ("block_ip", "allow_ip", "block_port", "allow_port", "add_firewall_rule", "set_rate_limit")
            gone = fresh or (has_rule and f"netassist:{e['change_id']}" not in present) \
                or (e.get("tool") == "set_bandwidth_limit" and params.get("interface") in lost_ifaces)
            if gone:
                self.ledger.update(e["change_id"], status="lost", lost_reason="not present in the kernel at startup (namespace restarted?)")
                report["lost_changes"].append({"change_id": e["change_id"], "describe": e.get("describe", "")})
        if fresh:
            (self.settings.state_dir / "window.json").unlink(missing_ok=True)   # nothing left to revert
        if report["lost_tc"] or report["lost_changes"]:
            self.audit.log("state_reconciled", **report)
            log.warning("saved state did not match the kernel; marked as lost: %s", report)
        return report

    def target_problem(self) -> str | None:
        """Refuse to change anything unless this process really is on the configured server (right namespace and interface)."""
        s = self.settings
        try:
            ifaces = self.backend.interfaces()
        except Exception as e:  # noqa: BLE001
            return f"cannot read network interfaces: {e}"
        if any(i["name"] == s.iface and i["ipv4"] == s.server_ip for i in ifaces):
            return None
        seen = ", ".join(f"{i['name']}={i['ipv4']}" for i in ifaces)
        return (f"wrong network namespace: expected interface {s.iface} with address {s.server_ip}, but this process sees [{seen}]. "
                "Connect to the MCP server in the lab (--server http://172.30.0.10:8000/mcp) instead of starting one on this machine.")


_runtime: Runtime | None = None


def get_runtime() -> Runtime:
    global _runtime
    if _runtime is None:
        _runtime = Runtime()
    return _runtime


def reset_runtime(**kw) -> Runtime:
    """Create a fresh runtime (used by tests and demos)."""
    global _runtime
    if _runtime and _runtime.tx._timer:
        _runtime.tx._timer.cancel()
    _runtime = Runtime(**kw)
    return _runtime
