"""The rule engine: deterministic, no AI. Decides ALLOW / ALLOW_WITH_VALIDATION / REQUIRE_CONFIRMATION / DENY.

Policy YAML only *names* conditions; the code for each condition lives here, so policy files cannot execute anything."""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from firewall.parse import covers, parse_rate
from .policy_models import ActionsFile, PlaybooksFile, PolicyFile, ProtectedFile, ValidationFile

ALLOW, VALIDATE, CONFIRM, DENY = "ALLOW", "ALLOW_WITH_VALIDATION", "REQUIRE_CONFIRMATION", "DENY"
DROP_ACTIONS = ("DROP", "REJECT")
FILES = ["policy.yaml", "protected.yaml", "actions.yaml", "validation.yaml", "playbooks.yaml"]


class PolicyError(RuntimeError):
    pass


@dataclass
class Decision:
    level: str
    reason: str
    rule: str | None = None
    profile: str | None = None
    noop: bool = False
    enforced: bool = True
    alternatives: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["decision"] = d.pop("level")
        return d


ALTERNATIVES = {
    "target_in_protected_ips": "Protected hosts can never be blocked. If one misbehaves, report it to the administrator or rate-limit a specific non-protected port.",
    "port_in_protected_ports_and_action_is_drop": "Protected management ports cannot be blocked. You can restrict access to a specific allowed source, or rate-limit new connections per source (needs confirmation).",
    "prefix_shorter_than_max_block_prefix": "Block individual addresses or a narrower network (the policy limit is shown in the reason).",
    "action_is_drop_and_no_source_and_no_port": "A blanket DROP would cut off everything. Specify a source address and/or a port.",
    "applies_to_protected_port": "Protected ports cannot be rate-limited. Limit a different port or protocol.",
    "applies_to_protected_ip": "Protected hosts cannot be rate-limited.",
    "interface_not_managed": "Use one of the managed interfaces listed by get_network_context.",
    "classes_exceed_parent_rate": "Lower the class rates so they fit inside the total rate.",
    "critical_service": "Critical services need a higher rate floor or a human confirmation.",
}


def normalize(tool: str, p: dict) -> dict:
    """Map tool-level parameters to a common shape the conditions understand."""
    if tool == "block_ip":
        return {"action": "DROP", "src": p.get("ip"), "dport": None, "protocol": "any", "dst": None}
    if tool == "allow_ip":
        return {"action": "ACCEPT", "src": p.get("ip"), "dport": None, "protocol": "any", "dst": None}
    if tool in ("block_port", "allow_port"):
        return {"action": "DROP" if tool == "block_port" else "ACCEPT", "src": p.get("src"), "dport": p.get("port"),
                "protocol": p.get("protocol", "tcp"), "dst": None}
    if tool == "add_firewall_rule":
        return {"action": p.get("action"), "src": p.get("src"), "dst": p.get("dst"), "dport": p.get("dport"),
                "protocol": p.get("protocol", "any")}
    if tool == "set_rate_limit":
        return {"action": "LIMIT", "src": p.get("src"), "dport": p.get("dport"), "protocol": p.get("protocol"),
                "rate_pps": parse_rate(p["rate"]), "dst": None}
    if tool == "set_bandwidth_limit":
        return {"interface": p.get("interface"), "rate_mbit": float(p["rate_mbit"]), "classes": p.get("classes") or []}
    return dict(p)


class PolicyEngine:
    def __init__(self, rules_dir: Path):
        self.dir = Path(rules_dir)
        try:
            raw = {n: yaml.safe_load((self.dir / n).read_text()) for n in FILES}
            self.policy = PolicyFile(**raw["policy.yaml"])
            self.protected = ProtectedFile(**raw["protected.yaml"]).protected
            self.actions = ActionsFile(**raw["actions.yaml"]).actions
            self.validation = ValidationFile(**raw["validation.yaml"]).profiles
            pb = PlaybooksFile(**raw["playbooks.yaml"])
            self.conditions, self.playbooks = pb.conditions, pb.playbooks
        except (OSError, yaml.YAMLError, ValidationError, TypeError) as e:
            raise PolicyError(f"invalid policy in {self.dir}: {e}") from e
        for name, a in self.actions.items():
            if a.validation_profile and a.validation_profile not in self.validation:
                raise PolicyError(f"action {name} references unknown validation profile {a.validation_profile}")
        for pbk in self.playbooks:
            if pbk["trigger"] not in self.conditions:
                raise PolicyError(f"playbook {pbk['name']} has unknown trigger {pbk['trigger']}")
            if pbk.get("validate_with") not in self.validation:
                raise PolicyError(f"playbook {pbk['name']} references unknown validation profile")
        self._file_hash = self.policy_hash()

    # ------------------------------------------------------------------ helpers
    def policy_hash(self) -> str:
        h = hashlib.sha256()
        for n in FILES:
            h.update((self.dir / n).read_bytes())
        return h.hexdigest()[:16]

    @property
    def limits(self):
        return self.policy.limits

    @property
    def protected_ips(self) -> list[str]:
        return [i.ip for i in self.protected.ips]

    @property
    def allowed_targets(self) -> list[str]:
        return self.policy.allowed_test_targets

    def summary(self) -> dict:
        return {"mode": self.policy.mode, "policy_hash": self._file_hash, "managed_interfaces": self.policy.managed_interfaces,
                "protected_ips": [i.model_dump() for i in self.protected.ips],
                "protected_ports": [p.model_dump() for p in self.protected.ports],
                "critical_services": {k: v.model_dump() for k, v in self.protected.critical_services.items()},
                "limits": self.limits.model_dump(), "allowed_test_targets": self.allowed_targets,
                "validation_profiles": list(self.validation), "playbooks": [p["name"] for p in self.playbooks]}

    # ------------------------------------------------------------------ conditions
    def _net(self, p):
        return ipaddress.ip_network(p["src"], strict=False) if p.get("src") else None

    def _port_hit(self, p, items) -> bool:
        port, proto = p.get("dport"), p.get("protocol")
        return port is not None and any(i.port == port and proto in ("any", i.protocol) for i in items)

    def _cond(self, name, arg, tool, p, ctx) -> bool:
        drop = p.get("action") in DROP_ACTIONS
        net = self._net(p) if "src" in p else None
        lim = self.limits
        if name == "target_in_protected_ips":
            return bool(drop and net and any(ipaddress.ip_address(i) in net for i in self.protected_ips))
        if name == "prefix_shorter_than_max_block_prefix":
            return bool(drop and net and net.prefixlen < lim.max_block_prefix)
        if name == "target_is_own_interface_address":
            return bool(drop and net and any(ipaddress.ip_address(i) in net for i in ctx.get("own_ips", []) if i))
        if name == "port_in_protected_ports_and_action_is_drop":
            return bool(drop and self._port_hit(p, self.protected.ports))
        if name == "action_is_drop_and_no_source_and_no_port":
            return bool(drop and not p.get("src") and not p.get("dport") and not p.get("dst") and p.get("protocol") == "any")
        if name == "interface_not_managed":
            return p.get("interface") not in self.policy.managed_interfaces
        if name == "classes_exceed_parent_rate":
            return sum(float(c.get("rate_mbit", 0)) for c in p.get("classes", [])) > p["rate_mbit"]
        if name == "applies_to_protected_port":
            return p.get("action") == "LIMIT" and self._port_hit(p, self.protected.ports)
        if name == "applies_to_protected_ip":
            return bool(p.get("action") == "LIMIT" and net and any(ipaddress.ip_address(i) in net for i in self.protected_ips))
        if name == "applies_to_critical_service":
            return p.get("action") == "LIMIT" and self._port_hit(p, self.protected.critical_services.values())
        if name == "prefix_length_below":
            return bool(net and net.prefixlen < int(arg))
        if name == "blocklist_size_above":
            n = sum(1 for r in ctx.get("rules", []) if r["target"] in DROP_ACTIONS and r["src"] and not r["dport"])
            return n > int(arg)
        if name == "protocol_is_icmp_and_action_is_drop":
            return bool(drop and p.get("protocol") == "icmp")
        if name == "rate_below_mbit":
            return p.get("rate_mbit", 1e9) < float(arg)
        raise PolicyError(f"policy references unknown condition: {name}")

    def _first(self, items, tool, p, ctx):
        for it in items:
            name, arg = (next(iter(it.items())) if isinstance(it, dict) else (it, None))
            if self._cond(name, arg, tool, p, ctx):
                return name
        return None

    def _bounds(self, rule, tool, params, p) -> str | None:
        for key, rng in (rule.bounds or {}).items():
            if key == "targets":
                for k in ("host", "target", "server"):
                    if params.get(k) and params[k] not in self.allowed_targets:
                        return f"{k} {params[k]} is not an allowed test target"
                continue
            val = p.get(key, params.get(key))
            if val is not None and not (rng[0] <= float(val) <= rng[1]):
                return f"{key}={val} is outside the allowed range {rng[0]}..{rng[1]}"
        if tool == "set_bandwidth_limit":
            lo, hi = self.limits.min_bandwidth_mbit, self.limits.max_bandwidth_mbit
            if not lo <= p["rate_mbit"] <= hi:
                return f"rate_mbit={p['rate_mbit']} is outside the policy limits {lo}..{hi}"
        return None

    def _critical_never(self, p) -> str | None:
        port = p.get("dport")
        for name, svc in self.protected.critical_services.items():
            if port is None or svc.port != port or p.get("protocol") not in ("any", svc.protocol):
                continue
            for rule in svc.never:
                if rule == "block" and p.get("action") in DROP_ACTIONS:
                    return f"critical service '{name}' (port {port}) must never be blocked"
                if rule.startswith("rate_limit_below_pps_") and p.get("action") == "LIMIT":
                    floor = float(rule.rsplit("_", 1)[1])
                    if p["rate_pps"] < floor:
                        return f"critical service '{name}' must not be rate-limited below {floor:g} packets/sec"
        return None

    def _conflict(self, tool, p, ctx) -> Decision | None:
        rules = [r for r in ctx.get("rules", []) if not r.get("is_base")]
        plain = lambda r: not any(r[k] for k in ("limit_pps", "hashlimit_above_pps", "connlimit_above"))  # noqa: E731
        src = str(ipaddress.ip_network(p["src"], strict=False)) if p.get("src") else None
        same = [r for r in rules if r["src"] == src and r["dport"] == p.get("dport") and plain(r)
                and r["protocol"] == ("any" if p.get("protocol") in (None, "any") else p["protocol"])]
        if tool in ("block_ip", "block_port", "allow_ip", "allow_port", "add_firewall_rule") and p.get("action"):
            tgt = "DROP" if p["action"] in DROP_ACTIONS else p["action"]
            if any((r["target"] == tgt) or (tgt == "DROP" and r["target"] == "REJECT") for r in same):
                return Decision(ALLOW, "an identical rule already exists; nothing to do", noop=True)
            opposite = [r for r in same if (r["target"] in DROP_ACTIONS) != (tgt == "DROP")]
            if opposite and tgt in ("DROP", "ACCEPT"):
                return Decision(CONFIRM, f"conflicts with existing rule ({opposite[0]['target']} for the same match); "
                                         "adding this changes which rule wins", rule="conflict")
        return None

    # ------------------------------------------------------------------ main entry
    def evaluate(self, tool: str, params: dict, ctx: dict | None = None) -> Decision:
        ctx = ctx or {}
        d = self._evaluate(tool, params, ctx)
        if d.level == DENY and self.policy.mode == "audit_only":
            return Decision(VALIDATE, f"[audit_only: not enforced] {d.reason}", d.rule, enforced=False)
        return d

    def _evaluate(self, tool, params, ctx) -> Decision:
        rule = self.actions.get(tool)
        if rule is None:                                                         # 1. default deny
            return Decision(DENY, f"tool '{tool}' is not permitted by policy (default deny)", rule="default_deny")
        try:
            p = normalize(tool, params)
        except (KeyError, ValueError, TypeError) as e:                           # 2. malformed
            return Decision(DENY, f"invalid parameters: {e}", rule="invalid_parameters")
        bad = self._bounds(rule, tool, params, p)                                # 2b. bounds
        if bad:
            return Decision(DENY, bad, rule="bounds")
        hit = self._first(rule.deny_if, tool, p, ctx)                            # 3. deny rules
        if hit:
            return Decision(DENY, f"policy rule '{hit}' forbids this action", rule=hit,
                            alternatives=[ALTERNATIVES.get(hit, "")] if ALTERNATIVES.get(hit) else [])
        crit = self._critical_never(p)                                           # 3b. critical services
        if crit:
            return Decision(DENY, crit, rule="critical_service", alternatives=[ALTERNATIVES["critical_service"]])
        adding = tool in ("block_ip", "allow_ip", "block_port", "allow_port", "add_firewall_rule", "set_rate_limit")
        if adding and len([r for r in ctx.get("rules", []) if not r.get("is_base")]) >= self.limits.max_active_agent_rules:
            return Decision(DENY, f"maximum of {self.limits.max_active_agent_rules} active assistant rules reached", rule="rule_limit")
        conflict = self._conflict(tool, p, ctx)                                  # 4. conflicts
        if conflict and conflict.noop:
            conflict.profile = None
            return conflict
        hit = self._first(rule.confirm_if, tool, p, ctx)                         # 5. confirmation
        if hit or (conflict and conflict.level == CONFIRM):
            why = f"policy rule '{hit}' requires confirmation" if hit else conflict.reason
            return Decision(CONFIRM, why, rule=hit or "conflict", profile=rule.validation_profile)
        level = {"allow": ALLOW, "allow_with_validation": VALIDATE, "require_confirmation": CONFIRM, "deny": DENY}[rule.decision]  # 6
        return Decision(level, "permitted by policy", rule=tool, profile=rule.validation_profile if level in (VALIDATE, CONFIRM) else None)
