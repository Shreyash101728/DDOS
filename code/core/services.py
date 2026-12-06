"""The service layer behind every MCP tool. Tools stay thin; all logic and safety live here.

Pipeline for every MUTATING tool:
  validate typed params -> policy decision -> (confirmation | dry-run) -> snapshot/apply/validate/commit-or-rollback -> audit."""
from __future__ import annotations

import math
import re
import secrets
import shlex
import time

from pydantic import ValidationError

from firewall.models import FirewallRule, RateLimit, validate_net
from firewall.parse import covers, parse_spec
from monitoring import detector, metrics as M
from traffic_control.models import BandwidthLimit
from validation.suite import ValidationSuite

from .backend import BackendError
from .config import CHAIN
from .policy_engine import ALLOW, CONFIRM, DENY, VALIDATE, Decision, PolicyError
from .transaction import Plan

MUTATING = {"block_ip", "unblock_ip", "allow_ip", "block_port", "allow_port", "add_firewall_rule", "remove_firewall_rule",
            "set_bandwidth_limit", "remove_bandwidth_limit", "set_rate_limit", "remove_rate_limit", "restore_backup"}


def _pol(d: Decision) -> dict:
    return {"decision": d.level, "reason": d.reason, "rule": d.rule, "enforced": d.enforced, "alternatives": d.alternatives}


def _errs(e: Exception) -> str:
    if isinstance(e, ValidationError):
        return "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors())
    return str(e)


class Services:
    def __init__(self, rt):
        self.rt = rt
        self._pending: dict[str, dict] = {}

    # ================================================================== infrastructure
    @property
    def tools(self) -> dict:
        return {n: getattr(self, n) for n in ALL_TOOLS}

    def call(self, _tool: str, /, **kwargs) -> dict:
        name = _tool
        """Single entry point used by the MCP server and the playbook runner (audited + timed)."""
        if name not in ALL_TOOLS:
            return {"ok": False, "action": name, "error": f"unknown tool: {name}"}
        t0 = time.time()
        self.rt.audit.log("tool_call", tool=name, params=kwargs)
        try:
            self.reap_expired()
            r = getattr(self, name)(**kwargs)
        except PolicyError as e:
            r = {"ok": False, "error": f"policy error: {e}"}
        except (BackendError, ValueError, KeyError, FileNotFoundError, TypeError) as e:
            r = {"ok": False, "error": f"{type(e).__name__}: {e}"}
        r.setdefault("action", name)
        r["elapsed_ms"] = round((time.time() - t0) * 1000, 1)
        self.rt.audit.log("tool_result", tool=name, ok=r.get("ok"), decision=(r.get("policy") or {}).get("decision"),
                          rolled_back=r.get("rolled_back"), elapsed_ms=r["elapsed_ms"])
        return r

    def _pctx(self) -> dict:
        return {"rules": self.rt.fw.list_rules(), "own_ips": [i["ipv4"] for i in self.rt.backend.interfaces() if i["ipv4"]]}

    def _simple_policy(self, tool: str, params: dict) -> Decision:
        d = self.rt.policy.evaluate(tool, params, self._pctx())
        self.rt.audit.log("policy_decision", tool=tool, params=params, **d.to_dict())
        return d

    def _denied(self, tool, d: Decision) -> dict:
        return {"ok": False, "action": tool, "policy": _pol(d), "error": f"denied by policy: {d.reason}",
                "message": f"Not allowed: {d.reason}", "rollback": {"available": False}}

    def reap_expired(self) -> list[str]:
        """Remove temporary rules whose duration has passed."""
        done = []
        for e in self.rt.ledger.all():
            if e.get("status") == "active" and e.get("expires_at") and e["expires_at"] < time.time():
                if self.rt.tx.rollback(e["change_id"], reason="expired").get("ok"):
                    done.append(e["change_id"])
        return done

    def _mutate(self, tool, params, plan_fn, confirmed=False, dry_run=False, force_confirmation=False) -> dict:
        try:
            canon, plan = plan_fn()
        except (ValidationError, ValueError, KeyError) as e:
            self.rt.audit.log("invalid_parameters", tool=tool, params=params, error=_errs(e))
            return {"ok": False, "action": tool, "error": f"invalid parameters: {_errs(e)}", "rollback": {"available": False}}
        d = self._simple_policy(tool, canon)
        if d.level == DENY:
            return self._denied(tool, d)
        if plan.noop_reason or d.noop:
            return {"ok": True, "action": tool, "noop": True, "policy": _pol(d), "message": plan.noop_reason or d.reason}
        preview = {"describe": plan.describe, "commands": plan.commands}
        if (d.level == CONFIRM or force_confirmation) and not confirmed:
            if force_confirmation and d.level != CONFIRM:
                d = Decision(CONFIRM, "playbook escalation requires human confirmation", rule="playbook_confirmation", profile=d.profile)
            self._prune_pending()
            token = secrets.token_urlsafe(16)
            self._pending[token] = {"tool": tool, "params": params, "ts": time.time()}
            return {"ok": False, "action": tool, "needs_confirmation": True, "confirmation_token": token, "policy": _pol(d),
                    "preview": preview, "message": f"Human confirmation required: {d.reason}. Nothing has been changed yet."}
        if dry_run:
            return {"ok": True, "action": tool, "dry_run": True, "policy": _pol(d), "preview": preview,
                    "message": "Dry run: nothing was changed."}
        problem = self.rt.target_problem()
        if problem:
            self.rt.audit.log("change_refused", tool=tool, reason=problem)
            return {"ok": False, "action": tool, "policy": _pol(d), "error": problem, "rollback": {"available": False}}
        r = self.rt.tx.execute(tool, canon, plan, d, d.profile)
        r["action"], r["policy"] = tool, _pol(d)
        r["message"] = r.get("message") or (plan.describe if r["ok"] else r.get("error", ""))
        return r

    def _prune_pending(self):
        ttl = self.rt.policy.limits.pending_confirmation_ttl_s
        for t in [t for t, v in self._pending.items() if time.time() - v["ts"] > ttl]:
            self._pending.pop(t)

    def confirm_action(self, token: str) -> dict:
        """Executes a previously previewed action. The AGENT calls this only after a human typed 'yes';
        the token is never shown to the LLM."""
        self._prune_pending()
        p = self._pending.pop(token, None)
        if not p:
            return {"ok": False, "error": "unknown or expired confirmation token"}
        self.rt.audit.log("human_confirmed", tool=p["tool"], params=p["params"])
        r = getattr(self, p["tool"])(**p["params"], confirmed=True)
        r["confirmed_by_human"] = True
        return r

    # ================================================================== firewall
    @staticmethod
    def _rule_view(r: dict, counters: dict | None = None) -> dict:
        v = {"num": r["num"], "target": r["target"], "protocol": r["protocol"], "src": r["src"], "dst": r["dst"], "dport": r["dport"],
             "tag": r["tag"], "base": r["is_base"]}
        if r["limit_pps"]:
            v["limit_pps"] = r["limit_pps"]
        if r["hashlimit_above_pps"]:
            v["per_source_above_pps"] = r["hashlimit_above_pps"]
        if r["connlimit_above"]:
            v["max_connections"] = r["connlimit_above"]
        if r["ctstate"]:
            v["ctstate"] = r["ctstate"]
        if counters and r["num"] in counters:
            v["packets"], v["bytes"] = counters[r["num"]]["pkts"], counters[r["num"]]["bytes"]
        return v

    def get_firewall_rules(self, include_counters: bool = False) -> dict:
        rules = self.rt.fw.list_rules()
        cnt = {c["num"]: c for c in self.rt.fw.counters()} if include_counters else None
        return {"ok": True, "chain": CHAIN, "count": len(rules), "assistant_rule_count": sum(1 for r in rules if not r["is_base"]),
                "rules": [self._rule_view(r, cnt) for r in rules],
                "note": "Base rules (tag netassist:base) sit at the top and keep established traffic and protected hosts/ports reachable."}

    @staticmethod
    def _is_plain(r: dict) -> bool:
        return not (r["limit_pps"] or r["hashlimit_above_pps"] or r["connlimit_above"])

    def _blocks_for(self, net: str) -> list[dict]:
        """Assistant rules that block exactly this source (whole-address blocks, not port rules or rate limits)."""
        return [r for r in self.rt.fw.agent_rules() if r["src"] == net and r["target"] in ("DROP", "REJECT") and not r["dport"]
                and r["protocol"] == "any" and self._is_plain(r)]

    def _take_out(self, tags: list[str], cid: str) -> list[dict]:
        """Remove rules by tag as part of change `cid`; returns what is needed to put them back."""
        removed = []
        for tag in tags:
            removed += self.rt.fw.delete_tag(tag)
            orig = tag.split(":", 1)[1]
            if self.rt.ledger.get(orig):
                self.rt.ledger.update(orig, status="removed", removed_by=cid)
        return removed

    def _put_back_ops(self, tags: list[str], removed: list[dict]) -> list[dict]:
        ops = [{"kind": "fw_reinsert", "items": removed}] if removed else []
        for tag in tags:
            orig = tag.split(":", 1)[1]
            if self.rt.ledger.get(orig):
                ops.append({"kind": "ledger_status", "change_id": orig, "status": "active"})
        return ops

    def _drop_counter(self, tag: str) -> int:
        cnt = {c["num"]: c for c in self.rt.fw.counters()}
        return sum(cnt[r["num"]]["pkts"] for r in self.rt.fw.list_rules() if r["tag"] == tag and r["num"] in cnt)

    def _fw_plan(self, rule: FirewallRule, describe: str, position="append", expires_in=None, negative_src=None, replaces: list[str] | None = None):
        """`replaces`: tags of rules this one contradicts; they leave in the same change, so no contradictory state is left behind."""
        fw, suite, server = self.rt.fw, self.rt.suite, self.rt.settings.server_ip
        placeholder = rule.to_spec("netassist:<change_id>")
        replaces = replaces or []

        def apply(cid):
            tag = f"netassist:{cid}"
            removed = self._take_out(replaces, cid)
            fw.add(rule.to_spec(tag), position)
            return {"tag": tag, "removed": removed, "rule": f"{rule.action} src={rule.src or 'any'} proto={rule.protocol} dport={rule.dport or 'any'}"}

        def goal(applied):
            checks = [{"name": f"rule_present:{applied['tag']}", "type": "rule_present", "passed": any(r["tag"] == applied["tag"] for r in fw.list_rules()),
                       "measured": "present", "threshold": "rule must exist", "value": None, "detail": ""}]
            if negative_src:
                neg = suite.expect_blocked(negative_src, server)
                if self.rt.backend.name == "real" and neg["measured"] == "dropped":    # the probe failed; prove OUR rule is what dropped it
                    hits = self._drop_counter(applied["tag"])
                    neg["measured"], neg["passed"] = f"dropped ({hits} packets counted by the rule)", hits > 0
                    neg["value"] = hits
                checks.append(neg)
            return checks

        op = "A" if position == "append" else "I"
        cmds = [f"iptables -D {CHAIN} <rules tagged {t}>" for t in replaces] + [f"iptables -{op} {CHAIN} {shlex.join(placeholder)}"]
        return Plan(describe=describe, commands=cmds, apply=apply,
                    inverse=lambda applied, pre: self._put_back_ops(replaces, applied["removed"]) + [{"kind": "fw_delete_tag", "tag": applied["tag"]}],
                    goal=goal, expires_in=expires_in)

    def _ttl(self, duration_s):
        return float(duration_s) if duration_s else float(self.rt.policy.limits.default_block_duration_s)

    def block_ip(self, ip: str, duration_s: int | None = None, dry_run: bool = False, confirmed: bool = False, _force_confirmation: bool = False) -> dict:
        def plan():
            # --ctdir ORIGINAL drops everything in flows the host opened, old or new, while replies to connections the server opened
            # (such as validation asking the probe agent on that host) still pass. Deleting its conntrack entries would not work:
            # the server's next ACK would recreate them in the reverse direction and the established rule would let the stream through.
            rule = FirewallRule(action="DROP", src=ip, from_source_only=True)
            host = rule.src.split("/")[0] if rule.src.endswith("/32") else None
            allows = [r["tag"] for r in self.rt.fw.agent_rules() if r["src"] == rule.src and r["target"] == "ACCEPT" and not r["dport"] and self._is_plain(r)]
            return {"ip": rule.src}, self._fw_plan(rule, f"Blocked inbound traffic from {rule.src}", position="block", expires_in=self._ttl(duration_s),
                                                   negative_src=host, replaces=allows)
        return self._mutate("block_ip", {"ip": ip, "duration_s": duration_s, "dry_run": dry_run}, plan, confirmed, dry_run, _force_confirmation)

    def unblock_ip(self, ip: str, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            net = FirewallRule(action="ACCEPT", src=ip).src
            blocks = self._blocks_for(net)
            tags = [r["tag"] for r in blocks]
            host = net.split("/")[0] if net.endswith("/32") else None

            def apply(cid):
                return {"removed": self._take_out(tags, cid), "tags": tags}

            def goal(applied):
                left = self._blocks_for(net)
                checks = [{"name": f"block_removed:{net}", "type": "rule_absent", "passed": not left, "measured": f"{len(left)} blocking rule(s) left",
                           "threshold": "no blocking rule for this source", "value": len(left), "detail": ""}]
                if host:
                    checks.append(self.rt.suite.expect_reachable(host, self.rt.settings.server_ip))
                return checks
            p = Plan(describe=f"Unblocked {net}", commands=[f"iptables -D {CHAIN} <rules tagged {t}>" for t in tags], apply=apply,
                     inverse=lambda applied, pre: self._put_back_ops(applied["tags"], applied["removed"]), goal=goal)
            if not blocks:
                wider = [r["src"] for r in self.rt.fw.agent_rules() if r["src"] and r["target"] in ("DROP", "REJECT") and not r["dport"] and covers(r["src"], net)]
                if wider:
                    raise ValueError(f"{net} is blocked by the wider rule for {wider[0]}; unblock {wider[0]} instead")
                p.noop_reason = f"{net} is not blocked; nothing to do"
            return {"ip": net}, p
        return self._mutate("unblock_ip", {"ip": ip, "dry_run": dry_run}, plan, confirmed, dry_run)

    def allow_ip(self, ip: str, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            rule = FirewallRule(action="ACCEPT", src=ip)
            blocks = [r["tag"] for r in self._blocks_for(rule.src)]
            return {"ip": rule.src}, self._fw_plan(rule, f"Allow-listed {rule.src}" + (" and removed its block" if blocks else ""), position="top", replaces=blocks)
        return self._mutate("allow_ip", {"ip": ip, "dry_run": dry_run}, plan, confirmed, dry_run)

    def block_port(self, port: int, protocol: str = "tcp", src: str | None = None, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            rule = FirewallRule(action="DROP", protocol=protocol, dport=port, src=src)
            return {"port": port, "protocol": protocol, "src": rule.src}, self._fw_plan(rule, f"Blocked {protocol}/{port}" + (f" from {rule.src}" if rule.src else ""), position="before_limits")
        return self._mutate("block_port", {"port": port, "protocol": protocol, "src": src}, plan, confirmed, dry_run)

    def allow_port(self, port: int, protocol: str = "tcp", src: str | None = None, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            rule = FirewallRule(action="ACCEPT", protocol=protocol, dport=port, src=src)
            return {"port": port, "protocol": protocol, "src": rule.src}, self._fw_plan(rule, f"Allowed {protocol}/{port}", position="top")
        return self._mutate("allow_port", {"port": port, "protocol": protocol, "src": src}, plan, confirmed, dry_run)

    def add_firewall_rule(self, action: str, protocol: str = "any", src: str | None = None, dst: str | None = None,
                          dport: int | None = None, duration_s: int | None = None, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            rule = FirewallRule(action=action, protocol=protocol, src=src, dst=dst, dport=dport)
            canon = {"action": rule.action, "protocol": rule.protocol, "src": rule.src, "dst": rule.dst, "dport": rule.dport}
            pos = "top" if rule.action == "ACCEPT" else "before_limits"
            return canon, self._fw_plan(rule, f"Added rule {rule.action} proto={rule.protocol} src={rule.src or 'any'} dport={rule.dport or 'any'}",
                                        position=pos, expires_in=float(duration_s) if duration_s else None)
        return self._mutate("add_firewall_rule", {"action": action, "protocol": protocol, "src": src, "dst": dst, "dport": dport}, plan, confirmed, dry_run)

    def _removal_plan(self, tag: str, describe: str, orig_change: str | None):
        fw = self.rt.fw

        def apply(cid):
            removed = fw.delete_tag(tag)
            if orig_change:
                self.rt.ledger.update(orig_change, status="removed", removed_by=cid)
            return {"tag": tag, "removed_rules": len(removed), "removed": removed}
        return Plan(describe=describe, commands=[f"iptables -D {CHAIN} <rules tagged {tag}>"], apply=apply,
                    inverse=lambda applied, pre: [{"kind": "fw_reinsert", "items": applied["removed"]}]
                    + ([{"kind": "ledger_status", "change_id": orig_change, "status": "active"}] if orig_change else []))

    def remove_firewall_rule(self, change_id: str | None = None, rule_num: int | None = None, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            rules = self.rt.fw.list_rules()
            if rule_num is not None:
                match = [r for r in rules if r["num"] == rule_num]
                if not match:
                    raise ValueError(f"no rule number {rule_num}")
                if match[0]["is_base"] or not (match[0]["tag"] or "").startswith("netassist:"):
                    raise ValueError("base/protective rules cannot be removed by the assistant")
                tag = match[0]["tag"]
            elif change_id:
                tag = f"netassist:{change_id}"
            else:
                raise ValueError("give change_id or rule_num")
            if not any(r["tag"] == tag and not r["is_base"] for r in rules):
                raise ValueError(f"no assistant rule found for {tag}")
            cid = tag.split(":", 1)[1]
            return {"change_id": cid}, self._removal_plan(tag, f"Removed rule(s) from change {cid}", cid)
        return self._mutate("remove_firewall_rule", {"change_id": change_id, "rule_num": rule_num}, plan, confirmed, dry_run)

    # ================================================================== bandwidth (tc)
    def get_bandwidth_config(self, interface: str = "eth0") -> dict:
        d = self._simple_policy("get_bandwidth_config", {"interface": interface})
        if d.level == DENY:
            return self._denied("get_bandwidth_config", d)
        out = {"ok": True, **self.rt.tc.show(interface), "server_ip": self.rt.settings.server_ip, "target_problem": self.rt.target_problem()}
        lost = [x for x in self.rt.reconciled["lost_tc"] if x["interface"] == interface]
        if lost and not out["configured"]:
            out["lost_at_startup"] = lost[0]
        return out

    @staticmethod
    def _expected_mbit(bw: BandwidthLimit) -> float:
        if not bw.classes:
            return bw.rate_mbit
        default = next((c for c in bw.classes if c.name == "default"), None)
        return (default.ceil_mbit or default.rate_mbit) if default else bw.rate_mbit - bw.sum_class_rates

    def set_bandwidth_limit(self, interface: str, rate_mbit: float, classes: list[dict] | None = None, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            bw = BandwidthLimit(interface=interface, rate_mbit=rate_mbit, classes=classes or [])
            cmds = ["tc " + " ".join(c) for c in self.rt.tc._commands(bw)]
            canon = {"interface": bw.interface, "rate_mbit": bw.rate_mbit, "classes": [c.model_dump(mode="json") for c in bw.classes]}
            desc = f"Egress on {bw.interface} limited to {bw.rate_mbit:g} Mbit/s" + (f" with {len(bw.classes)} traffic class(es)" if bw.classes else "")
            return canon, Plan(describe=desc, commands=cmds, apply=lambda cid: self.rt.tc.set_limit(bw),
                               inverse=lambda applied, pre: [{"kind": "tc_restore", "state": pre["tc"]}],
                               goal=lambda applied: self._limit_checks(bw.interface),
                               ctx={"limit_mbit": self._expected_mbit(bw)})
        r = self._mutate("set_bandwidth_limit", {"interface": interface, "rate_mbit": rate_mbit, "classes": classes}, plan, confirmed, dry_run)
        return self._with_enforcement(r, interface, rate_mbit)

    def _limit_checks(self, iface: str) -> list[dict]:
        """Enforcement is decided from the kernel: the qdisc must exist with this rate, and test traffic must have gone through it."""
        v = self.rt.tc.verify(iface)
        k = v["kernel"]
        return [{"name": f"kernel_qdisc:{iface}", "type": "kernel_qdisc", "passed": v["enforced"], "measured": v["actual"], "threshold": v["expected"], "value": k["rate_mbit"], "detail": v["reason"] or ""},
                {"name": f"qdisc_traffic:{iface}", "type": "qdisc_traffic", "passed": k["sent_bytes"] > 0, "measured": f"{k['sent_bytes']} bytes through the qdisc, {k['dropped']} dropped",
                 "threshold": "test traffic must pass through the qdisc", "value": k["sent_bytes"], "detail": ""}]

    def _with_enforcement(self, r: dict, iface: str, rate_mbit) -> dict:
        checks = (r.get("validation") or {}).get("checks") or []
        if not r.get("ok") or r.get("noop") or r.get("dry_run") or r.get("needs_confirmation") or not checks:
            return r
        name = next((c["name"] for c in checks if c["type"] == "iperf_tcp"), None)
        measured = next((c["value"] for c in checks if c["name"] == name), None)
        before = (r.get("baseline_measurements") or {}).get(name)
        kernel = next(c["measured"] for c in checks if c["type"] == "kernel_qdisc")
        r["enforcement"] = {"enforced": True, "configured_mbit": float(rate_mbit), "kernel": kernel, "measured_mbit": measured, "measured_before_mbit": before}
        r["message"] = f"{r['message']}. Verified: kernel has {kernel}; measured {measured} Mbit/s" + (f" (before: {before} Mbit/s)" if before else "")
        return r

    def remove_bandwidth_limit(self, interface: str = "eth0", dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            BandwidthLimit(interface=interface, rate_mbit=1)  # validates the interface name
            if not self.rt.tc.state().get(interface):
                raise ValueError(f"no bandwidth limit created by NetAssist exists on {interface}")
            old = self.rt.tc.state()[interface]["rate_mbit"]

            def goal(applied):
                k = self.rt.tc.kernel(interface)
                checks = [{"name": f"kernel_qdisc:{interface}", "type": "kernel_qdisc", "passed": k["kind"] not in ("tbf", "htb"), "measured": k["kind"],
                           "threshold": "no NetAssist qdisc left", "value": None, "detail": ""}]
                m = self.rt.prober.iperf(self.rt.settings.server_ip, self.rt.settings.client_ip, 2, True)
                checks.append({"name": "throughput_after_removal", "type": "iperf_tcp", "passed": True, "measured": f"{m['mbit']} Mbit/s" if m.get("ok") else "not measured",
                               "threshold": f"informational (old limit {old:g} Mbit/s)", "value": m.get("mbit"), "detail": m.get("error", "")})
                return checks
            return {"interface": interface}, Plan(describe=f"Removed bandwidth limit on {interface}", commands=[f"tc qdisc del dev {interface} root"],
                                                   apply=lambda cid: {"cleared": self.rt.tc.clear(interface)},
                                                   inverse=lambda applied, pre: [{"kind": "tc_restore", "state": pre["tc"]}], goal=goal)
        return self._mutate("remove_bandwidth_limit", {"interface": interface}, plan, confirmed, dry_run)

    # ================================================================== rate limiting
    @staticmethod
    def _sig(parsed: dict) -> tuple:
        return tuple(parsed[k] for k in ("src", "dst", "protocol", "dport", "target", "limit_pps", "hashlimit_above_pps", "connlimit_above", "syn"))

    def set_rate_limit(self, protocol: str, rate: str | int | float, dport: int | None = None, burst: int | None = None,
                       per_source: bool = True, mode: str = "packets", src: str | None = None, duration_s: int | None = None,
                       dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            rl = RateLimit(protocol=protocol, rate=rate, dport=dport, burst=burst, per_source=per_source, mode=mode, src=src)
            canon = {"protocol": rl.protocol, "dport": rl.dport, "rate": rl.rate, "src": rl.src}
            specs_preview = rl.to_specs("<change_id>")
            existing = {self._sig(r) for r in self.rt.fw.agent_rules()}
            same = all(self._sig(parse_spec(s)) in existing for s in specs_preview)

            def apply(cid):
                specs = rl.to_specs(cid)
                if rl.protocol == "tcp" and rl.mode == "packets":
                    for spec in specs:
                        self.rt.fw.add(spec, "before_established")
                else:
                    for spec in specs:
                        self.rt.fw.add(spec, "append")
                return {"limit_id": cid, "tag": f"netassist:{cid}", "rate_pps": rl.rate_pps, "per_source": rl.per_source, "mode": rl.mode}

            def goal(applied):
                return [{"name": f"rule_present:{applied['tag']}", "type": "rule_present", "passed": any(r["tag"] == applied["tag"] for r in self.rt.fw.list_rules()),
                         "measured": "present", "threshold": "rule must exist", "value": None, "detail": ""}]
            scope = f"{rl.protocol}" + (f"/{rl.dport}" if rl.dport else "") + (" per source" if rl.per_source else " globally")
            where = "-I {} <before the ESTABLISHED rule>".format(CHAIN) if rl.protocol == "tcp" and rl.mode == "packets" else f"-A {CHAIN}"
            p = Plan(describe=f"Rate limit {rl.rate_pps:g} pkt/s ({rl.mode}) on {scope}",
                     commands=[f"iptables {where} {shlex.join(s)}" for s in specs_preview], apply=apply,
                     inverse=lambda applied, pre: [{"kind": "fw_delete_tag", "tag": applied["tag"]}], goal=goal,
                     expires_in=float(duration_s) if duration_s else None)
            if same:
                p.noop_reason = "an identical rate limit is already active; nothing to do"
            return canon, p
        return self._mutate("set_rate_limit", {"protocol": protocol, "rate": rate, "dport": dport, "per_source": per_source, "mode": mode, "src": src},
                            plan, confirmed, dry_run)

    def remove_rate_limit(self, limit_id: str, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            e = self.rt.ledger.get(limit_id)
            if not e or e.get("tool") != "set_rate_limit":
                raise ValueError(f"{limit_id} is not a rate limit created by set_rate_limit")
            if not any(r["tag"] == f"netassist:{limit_id}" for r in self.rt.fw.list_rules()):
                raise ValueError(f"rate limit {limit_id} is no longer active")
            return {"limit_id": limit_id}, self._removal_plan(f"netassist:{limit_id}", f"Removed rate limit {limit_id}", limit_id)
        return self._mutate("remove_rate_limit", {"limit_id": limit_id}, plan, confirmed, dry_run)

    def get_rate_limits(self) -> dict:
        cnt = {c["num"]: c for c in self.rt.fw.counters()}
        out = [self._rule_view(r, cnt) for r in self.rt.fw.agent_rules() if r["limit_pps"] or r["hashlimit_above_pps"] or r["connlimit_above"]]
        return {"ok": True, "rate_limits": out, "count": len(out)}

    # ================================================================== monitoring
    def _window(self, w) -> float:
        return max(0.2, min(float(w), 10.0))

    def get_interface_stats(self, interface: str = "eth0", window_s: float = 2.0) -> dict:
        return {"ok": True, **M.interface_stats(self.rt.backend, interface, self._window(window_s), self.rt.settings.link_mbit)}

    def get_traffic_stats(self, interface: str = "eth0", window_s: float = 2.0, top_n: int = 5) -> dict:
        t = M.traffic_stats(self.rt.backend, self.rt.fw, interface, self._window(window_s), max(1, min(int(top_n), 20)), tc=self.rt.tc)
        self._mark_blocked(t["sources"])
        note = "offered = arriving at the interface; accepted = reaching the server after the firewall"
        if t["idle"]:
            note = "no traffic arrived during this window, so zeros are the correct reading. " + note
        return {"ok": True, **t, "note": note}

    def get_top_talkers(self, interface: str = "eth0", window_s: float = 2.0, top_n: int = 5) -> dict:
        t = M.traffic_stats(self.rt.backend, self.rt.fw, interface, self._window(window_s), max(1, min(int(top_n), 20)))
        self._mark_blocked(t["sources"])
        return {"ok": True, "top_sources": t["sources"], "top_ports": t["ports"], "window_s": t["window_s"], "source_view": t.get("source_view"), "idle": t["idle"]}

    def _blocked_by(self, ip: str | None) -> str | None:
        """The firewall rule that drops this source, if any: a probe from it failing is then expected, not a network fault."""
        if not ip or ip in ("local", "server"):
            return None
        return next((r["src"] for r in self.rt.fw.agent_rules() if r["src"] and r["target"] in ("DROP", "REJECT") and not r["dport"] and covers(r["src"], ip)), None)

    def _mark_blocked(self, sources: list[dict]) -> None:
        for s in sources:
            if self._blocked_by(s["ip"]):
                s["blocked"] = True

    def _note_blocked(self, out: dict, source: str | None) -> dict:
        rule = self._blocked_by(source)
        if rule:
            out["firewall_note"] = f"source {source} is currently blocked by the firewall rule for {rule}, so this result reflects that rule"
        return out

    def get_active_connections(self) -> dict:
        return {"ok": True, **M.active_connections(self.rt.backend)}

    # ================================================================== validation tools
    def ping_host(self, host: str, count: int = 3, timeout_s: int = 2, source: str | None = None) -> dict:
        d = self._simple_policy("ping_host", {"host": host, "count": count})
        if d.level == DENY:
            return self._denied("ping_host", d)
        validate_net(host)
        r = self.rt.prober.ping(host, source, int(count), int(timeout_s))
        return self._note_blocked({"ok": r.get("ok", False), "host": host, "source": source or "server", **{k: v for k, v in r.items() if k != "ok"}}, source)

    def iperf_test(self, target: str, protocol: str = "tcp", duration_s: int = 3, bandwidth_mbit: float | None = None,
                   reverse: bool = True, source: str | None = None) -> dict:
        d = self._simple_policy("iperf_test", {"target": target, "duration_s": duration_s, "bandwidth_mbit": bandwidth_mbit})
        if d.level == DENY:
            return self._denied("iperf_test", d)
        if protocol not in ("tcp", "udp"):
            return {"ok": False, "error": "protocol must be tcp or udp"}
        r = self.rt.prober.iperf(target, source or self.rt.settings.client_ip, int(duration_s), reverse, protocol == "udp", bandwidth_mbit)
        return self._note_blocked({"target": target, "protocol": protocol, "reverse": reverse, "direction": "server->client" if reverse else "client->server", **r}, source)

    def check_port(self, host: str, port: int, source: str | None = None) -> dict:
        d = self._simple_policy("check_port", {"host": host})
        if d.level == DENY:
            return self._denied("check_port", d)
        r = self.rt.prober.tcp(host, int(port), source or self.rt.settings.client_ip)
        return self._note_blocked({"host": host, "port": port, **r}, source)

    def run_validation_suite(self, profile: str = "web_server") -> dict:
        try:
            return {"ok": True, **self.rt.suite.run(profile)}
        except KeyError as e:
            return {"ok": False, "error": str(e), "available_profiles": list(self.rt.policy.validation)}

    # ================================================================== context, policy, safety
    def get_network_context(self) -> dict:
        rt = self.rt
        rules = rt.fw.list_rules()
        blocked = [r["src"] for r in rules if not r["is_base"] and r["target"] in ("DROP", "REJECT") and r["src"] and not r["dport"]]
        m = M.build_metrics(rt.backend, rt.fw, rt.settings.iface, 1.0, rt.settings.link_mbit)
        conds = detector.evaluate_all(rt.policy.conditions, m, rt.baseline.load())
        m.pop("_sources")
        return {"ok": True, "backend": rt.backend.name, "interfaces": rt.backend.interfaces(), "server_ip": rt.settings.server_ip,
                "managed_interfaces": rt.policy.policy.managed_interfaces,
                "firewall": {"assistant_rules": sum(1 for r in rules if not r["is_base"]), "blocked_sources": blocked},
                "bandwidth": {i: {k: v for k, v in rt.tc.show(i).items() if k in ("configured", "enforced", "drift", "root_qdisc")} for i in rt.policy.policy.managed_interfaces},
                "lost_at_startup": rt.reconciled["lost_changes"], "target_problem": rt.target_problem(),
                "traffic_now": m, "baseline": rt.baseline.load(),
                "active_conditions": [n for n, c in conds.items() if c["triggered"]],
                "policy": rt.policy.summary(), "change_window_open": rt.tx._active_window() is not None}

    def check_policy(self, tool: str, params: dict | None = None) -> dict:
        """Dry policy check: would this tool call be allowed? Nothing is executed."""
        params = dict(params or {})
        params.pop("confirmed", None)
        mapping = {"block_ip": lambda: self.block_ip(**params, dry_run=True), "unblock_ip": lambda: self.unblock_ip(**params, dry_run=True), "allow_ip": lambda: self.allow_ip(**params, dry_run=True),
                   "block_port": lambda: self.block_port(**params, dry_run=True), "allow_port": lambda: self.allow_port(**params, dry_run=True),
                   "add_firewall_rule": lambda: self.add_firewall_rule(**params, dry_run=True),
                   "set_bandwidth_limit": lambda: self.set_bandwidth_limit(**params, dry_run=True),
                   "remove_bandwidth_limit": lambda: self.remove_bandwidth_limit(**params, dry_run=True),
                   "set_rate_limit": lambda: self.set_rate_limit(**params, dry_run=True)}
        try:
            if tool in mapping:
                r = mapping[tool]()
                tok = r.pop("confirmation_token", None)  # a policy check must never hand out a way to execute
                if tok:
                    self._pending.pop(tok, None)         # drop exactly the token this check created, never someone else's
                dec = (r.get("policy") or {})
                return {"ok": True, "tool": tool, "decision": dec.get("decision", "ALLOW" if r.get("ok") else "DENY"),
                        "reason": dec.get("reason") or r.get("error") or r.get("message"), "alternatives": dec.get("alternatives", []),
                        "would_be_noop": bool(r.get("noop")), "needs_confirmation": bool(r.get("needs_confirmation"))}
            d = self.rt.policy.evaluate(tool, params, self._pctx())
            return {"ok": True, "tool": tool, "decision": d.level, "reason": d.reason, "alternatives": d.alternatives}
        except TypeError as e:
            return {"ok": False, "error": f"bad parameters for {tool}: {e}"}

    def create_backup(self, label: str = "manual") -> dict:
        pre = self.rt.tx.pre_state()
        sid = self.rt.backups.create(re.sub(r"[^A-Za-z0-9 _.-]", "", label)[:40] or "manual", pre["firewall"], pre["tc"])
        self.rt.audit.log("backup_created", snapshot_id=sid)
        return {"ok": True, "snapshot_id": sid, "firewall_rules": len(pre["firewall"]), "tc_interfaces": list(pre["tc"])}

    def list_backups(self) -> dict:
        return {"ok": True, "backups": self.rt.backups.list()}

    def restore_backup(self, snapshot_id: str, dry_run: bool = False, confirmed: bool = False) -> dict:
        def plan():
            snap = self.rt.backups.load(snapshot_id)
            state = {"firewall": snap["firewall"], "tc": snap["tc"]}
            return {"snapshot_id": snapshot_id}, Plan(
                describe=f"Restored snapshot {snapshot_id} ({snap['label']})",
                commands=[f"restore {len(snap['firewall'])} NETASSIST rule(s) and tc state for {list(snap['tc']) or 'no interfaces'}"],
                apply=lambda cid: (self.rt.tx.restore_state(state), {"restored": snapshot_id})[1],
                inverse=lambda applied, pre: [{"kind": "fw_restore", "lines": pre["firewall"]}, {"kind": "tc_restore", "state": pre["tc"]}])
        return self._mutate("restore_backup", {"snapshot_id": snapshot_id}, plan, confirmed, dry_run)

    def rollback_change(self, change_id: str | None = None) -> dict:
        e = self.rt.ledger.get(change_id) if change_id else self.rt.ledger.last_active()
        if not e:
            return {"ok": False, "error": "nothing to roll back" if not change_id else f"unknown change {change_id}"}
        r = self.rt.tx.rollback(e["change_id"], reason="requested by administrator")
        if r.get("ok"):
            r["validation"] = self.rt.suite.run("connectivity_only")
            r["message"] = f"Rolled back {e['change_id']}: {e.get('describe', '')}"
        return r

    def begin_change_window(self, timeout_s: int | None = None) -> dict:
        t = int(timeout_s or self.rt.policy.limits.auto_revert_timeout_s)
        d = self._simple_policy("begin_change_window", {"timeout_s": t})
        return self._denied("begin_change_window", d) if d.level == DENY else self.rt.tx.begin_window(t)

    def confirm_change(self) -> dict:
        return self.rt.tx.confirm_window()

    def get_audit_log(self, n: int = 20, event: str | None = None) -> dict:
        return {"ok": True, "events": self.rt.audit.tail(max(1, min(int(n), 200)), event)}

    # ================================================================== baseline, conditions, playbooks
    def learn_baseline(self, samples: int = 5, window_s: float = 1.0) -> dict:
        rt = self.rt
        got = [M.build_metrics(rt.backend, rt.fw, rt.settings.iface, self._window(window_s), rt.settings.link_mbit) for _ in range(max(1, min(int(samples), 30)))]
        b = rt.baseline.learn(got)
        rt.audit.log("baseline_learned", **b)
        return {"ok": True, "baseline": b}

    def evaluate_conditions(self, window_s: float = 2.0, samples: int = 1) -> dict:
        rt = self.rt
        base = rt.baseline.load()
        need = 1
        if rt.backend.name == "real":
            need = max(1, min(3, math.ceil(max([c["when"].get("sustained_s", 0) for c in rt.policy.conditions.values()] + [0]) / self._window(window_s))))
        need = max(need, int(samples))
        last, ok_all = None, None
        for _ in range(need):
            m = M.build_metrics(rt.backend, rt.fw, rt.settings.iface, self._window(window_s), rt.settings.link_mbit)
            ev = detector.evaluate_all(rt.policy.conditions, m, base)
            ok_all = ev if ok_all is None else {n: {**ev[n], "triggered": ev[n]["triggered"] and ok_all[n]["triggered"]} for n in ev}
            last = m
        sources = last.pop("_sources")
        return {"ok": True, "metrics": last, "top_sources": sources, "baseline": base, "conditions": ok_all,
                "active": [n for n, c in ok_all.items() if c["triggered"]]}

    def detect_anomaly(self, window_s: float = 2.0) -> dict:
        ev = self.evaluate_conditions(window_s)
        base = ev["baseline"]
        ratios = {k: round(ev["metrics"][k] / max(float(base.get(k, 0)), 1.0), 1) for k in ("udp_pps", "tcp_pps", "icmp_pps", "total_pps")}
        return {"ok": True, "method": "threshold vs learned baseline (rule-based, explainable)", "anomalous": bool(ev["active"]),
                "reasons": [f"{n}: {ev['conditions'][n]['reason']}" for n in ev["active"]], "ratio_to_baseline": ratios,
                "baseline_learned": bool(base.get("learned")), "metrics": ev["metrics"]}

    def list_playbooks(self) -> dict:
        return {"ok": True, "playbooks": [{"name": p["name"], "description": p.get("description", ""), "trigger": p["trigger"],
                                           "steps": [s["tool"] for s in p["steps"]], "validate_with": p["validate_with"]} for p in self.rt.policy.playbooks]}

    def _targets(self, spec: str, ev: dict) -> list[str]:
        m = re.fullmatch(r"top_sources_above_share_pct_(\d+)", spec)
        if not m:
            raise ValueError(f"unsupported for_each: {spec}")
        own = {i["ipv4"] for i in self.rt.backend.interfaces()}
        prot = set(self.rt.policy.protected_ips)
        return [s["ip"] for s in ev["top_sources"] if s["share_pct"] >= int(m.group(1)) and s["ip"] not in own and s["ip"] not in prot
                and s["ip"] != self.rt.settings.client_ip]

    def run_playbook(self, name: str, dry_run: bool = False) -> dict:
        """Closed loop: condition -> least disruptive step -> validate -> re-measure -> escalate only if still bad.
        Every step is an ordinary tool call and is checked by the policy engine; policy always wins over the playbook."""
        pb = next((p for p in self.rt.policy.playbooks if p["name"] == name), None)
        if not pb:
            return {"ok": False, "error": f"unknown playbook {name}", "available": [p["name"] for p in self.rt.policy.playbooks]}
        ev = self.evaluate_conditions()
        trig = pb["trigger"]
        if not ev["conditions"][trig]["triggered"]:
            return {"ok": True, "ran": False, "message": f"Condition '{trig}' is not active ({ev['conditions'][trig]['reason']}); nothing to do.",
                    "metrics_before": ev["metrics"]}
        results, awaiting, recovered_early = [], None, False
        cur = ev
        for step in pb["steps"]:
            if recovered_early:
                results.append({"tool": step["tool"], "skipped": "not needed: the metric already recovered after the previous step"})
                continue
            calls = [{**step.get("params", {})}]
            if "for_each" in step:
                calls = [{**step.get("params", {}), "ip": ip} for ip in self._targets(step["for_each"], cur)] or []
                if not calls:
                    results.append({"tool": step["tool"], "skipped": "no eligible targets (protected/own hosts are never targeted)"})
                    continue
            for params in calls:
                needs_human = bool(step.get("require_confirmation")) and step["tool"] == "block_ip"
                if dry_run:
                    chk = self.check_policy(step["tool"], params)
                    would, why = chk["decision"], chk["reason"]
                    if needs_human and would != DENY:
                        would, why = CONFIRM, "escalation step: runs only if the condition is still active, and needs human confirmation"
                    results.append({"tool": step["tool"], "params": params, "would": would, "reason": why})
                    continue
                # Through self.call, so the escalation is audited and timed like every other tool call.
                r = self.call(step["tool"], **params, _force_confirmation=True) if needs_human else self.call(step["tool"], **params)
                results.append({"tool": step["tool"], "params": params, "ok": r.get("ok"), "decision": (r.get("policy") or {}).get("decision"),
                                "message": r.get("message") or r.get("error"), "rolled_back": r.get("rolled_back"), "change_id": r.get("change_id")})
                if r.get("needs_confirmation"):
                    awaiting = {"tool": step["tool"], "params": params, "confirmation_token": r["confirmation_token"], "preview": r["preview"]}
                    break
                if r.get("rolled_back") and pb.get("on_validation_fail") == "rollback":
                    return {"ok": False, "ran": True, "playbook": name, "steps": results, "stopped": "validation failed; step rolled back",
                            "metrics_before": ev["metrics"]}
            if awaiting:
                break
            if dry_run:                     # a dry run lists every step; later steps run for real only if still needed
                continue
            cur = self.evaluate_conditions()
            if not cur["conditions"][trig]["triggered"]:
                recovered_early = True
        final = cur if not dry_run else ev
        out = {"ok": True, "ran": not dry_run, "dry_run": dry_run, "playbook": name, "steps": results, "metrics_before": ev["metrics"],
               "metrics_after": final["metrics"], "condition_after": final["conditions"][trig],
               "recovered": not final["conditions"][trig]["triggered"]}
        if awaiting:
            out.update({"needs_confirmation": True, "confirmation_token": awaiting["confirmation_token"], "preview": awaiting["preview"],
                        "message": "A step needs human confirmation before the playbook can continue."})
        return out


ALL_TOOLS = ["get_firewall_rules", "add_firewall_rule", "remove_firewall_rule", "block_ip", "unblock_ip", "allow_ip", "block_port", "allow_port",
             "get_bandwidth_config", "set_bandwidth_limit", "remove_bandwidth_limit", "set_rate_limit", "remove_rate_limit", "get_rate_limits",
             "get_interface_stats", "get_traffic_stats", "get_active_connections", "get_top_talkers", "ping_host", "iperf_test", "check_port",
             "run_validation_suite", "get_network_context", "check_policy", "create_backup", "list_backups", "restore_backup", "rollback_change",
             "begin_change_window", "confirm_change", "get_audit_log", "learn_baseline", "evaluate_conditions", "detect_anomaly",
             "list_playbooks", "run_playbook", "confirm_action"]
