
"""Compact human-readable rendering of tool results (used by the CLI and by the offline MockLLM)."""
from __future__ import annotations


def _validation_line(v: dict | None) -> str:
    if not v or not v.get("checks"):
        return ""
    ok = sum(1 for c in v["checks"] if c["passed"])
    s = f"Validation: {ok}/{len(v['checks'])} checks passed ({v.get('profile') or 'goal checks'})."
    bad = [c for c in v["checks"] if not c["passed"]]
    if bad:
        s += " Failed: " + "; ".join(
            f"{c['name']} -> {c['measured']} (needed {c['threshold']})"
            for c in bad[:3]
        ) + "."
    else:
        key = [
            f"{c['measured']}"
            for c in v["checks"]
            if c["type"] in ("ping", "iperf_tcp", "http", "negative", "reachable")
        ]
        if key:
            s += " Measured: " + ", ".join(key[:4]) + "."
    return s


def render_result(tool: str, r: dict) -> str:
    if r.get("declined_by_user"):
        return "You declined; nothing was changed."

    pol = r.get("policy") or {}
    if pol.get("decision") == "DENY" or (
        r.get("error", "").startswith("denied by policy")
    ):
        alt = (pol.get("alternatives") or [""])[0]
        return f"Not allowed: {pol.get('reason') or r.get('error')}." + (
            f" {alt}" if alt else ""
        )

    if r.get("noop"):
        return f"Nothing to do: {r.get('message')}"

    if r.get("rolled_back"):
        rb = r.get("rollback") or {}
        return (
            f"The change was applied but validation failed, so it was rolled back automatically "
            f"(state identical to before: {rb.get('state_verified_identical')}). "
            + _validation_line(r.get("validation"))
        )

    if r.get("dry_run"):
        return (
            f"Dry run: {r['preview']['describe']}. Commands: "
            + "; ".join(r["preview"]["commands"][:3])
        )

    if r.get("needs_confirmation"):
        return f"Waiting for confirmation: {r.get('message')}"

    if r.get("error"):
        return f"Failed: {r['error']}"

    # Display the current bandwidth configuration.
    if tool == "get_bandwidth_config":
        lines = [
            f"Interface: {r.get('interface', 'unknown')}",
            f"Root qdisc in the kernel: {r.get('root_qdisc', 'unknown')}",
            f"Managed by NetAssist: {'Yes' if r.get('ours') else 'No'}",
        ]

        configured = r.get("configured")
        if configured or r.get("enforced"):
            lines.append(f"Enforced by the kernel: {'Yes' if r.get('enforced') else 'NO'}")
        if r.get("drift"):
            lines.append(f"WARNING: {r['drift']}")
        lost = r.get("lost_at_startup")
        if lost:
            lines.append(
                f"Note: a {lost.get('rate_mbit')} Mbit/s limit was saved earlier but was gone from the kernel when the server started "
                "(a container restart clears it). It is not enforced; set it again if you still want it."
            )
        if r.get("target_problem"):
            lines.append(f"WARNING: {r['target_problem']}")
        kernel = r.get("kernel") or {}
        if r.get("enforced"):
            lines.append(f"Through this qdisc so far: {kernel.get('sent_bytes', 0)} bytes sent, {kernel.get('dropped', 0)} packets dropped")
        if configured:
            lines.append(
                f"Configured bandwidth: {configured.get('rate_mbit', 'N/A')} Mbit/s"
            )
            lines.append(
                f"Configuration type: {configured.get('kind', 'N/A')}"
            )

            saved_classes = configured.get("classes") or []
            if saved_classes:
                lines.append("Configured traffic classes:")
                for c in saved_classes:
                    lines.append(
                        f"  {c.get('name', 'unnamed')}: "
                        f"{c.get('rate_mbit', 'N/A')} Mbit/s"
                    )

        for field in ("qdisc", "classes", "filters"):
            entries = r.get(field) or []
            lines.append(f"{field.capitalize()}:")
            if entries:
                lines.extend(f"  {entry}" for entry in entries)
            else:
                lines.append("  None")

        return "\n".join(lines)

    if tool == "get_firewall_rules":
        rows = [x for x in r["rules"] if not x["base"]]
        if not rows:
            return f"No assistant rules active ({r['count']} protective base rules in place)."
        return f"{len(rows)} assistant rule(s): " + "; ".join(
            f"#{x['num']} {x['target']} "
            + " ".join(
                f"{k}={x[k]}"
                for k in (
                    "src",
                    "protocol",
                    "dport",
                    "per_source_above_pps",
                    "limit_pps",
                )
                if x.get(k)
            )
            + (f" [{x['packets']} pkts]" if "packets" in x else "")
            for x in rows
        )

    if tool == "get_rate_limits":
        rows = r.get("rate_limits") or []
        if not rows:
            return "No rate limits active."
        return f"{len(rows)} rate-limit rule(s): " + "; ".join(
            f"#{x['num']} {x['protocol']}" + (f"/{x['dport']}" if x.get("dport") else "")
            + (f" above {x['per_source_above_pps']:g} pkt/s per source" if x.get("per_source_above_pps") else "")
            + (f" at {x['limit_pps']:g} pkt/s" if x.get("limit_pps") else "")
            + (f" max {x['max_connections']} connections" if x.get("max_connections") else "")
            + f" -> {x['target']} [{x.get('packets', 0)} pkts] ({x.get('tag')})"
            for x in rows
        )

    if tool == "get_active_connections":
        return (
            f"{r.get('total', 0)} connection(s): {r.get('states') or 'none'}. "
            f"Top sources: {r.get('per_source') or 'none'}. Listening ports: {r.get('listening') or 'none'}."
        )

    if tool == "list_backups":
        rows = r.get("backups") or []
        if not rows:
            return "No backups yet."
        return f"{len(rows)} backup(s): " + "; ".join(
            f"{x['id']} ({x['label']}: {x['firewall_rules']} rules, tc on {x['tc_interfaces'] or 'nothing'})" for x in rows[-10:]
        )

    if tool == "create_backup":
        return f"Backup {r['snapshot_id']} created ({r['firewall_rules']} rules, tc on {r['tc_interfaces'] or 'nothing'})."

    if tool == "get_audit_log":
        rows = r.get("events") or []
        if not rows:
            return "The audit log is empty."
        return f"Last {len(rows)} audit events:\n" + "\n".join(
            "  " + " ".join(str(x) for x in (e.get("event"), e.get("tool") or e.get("change_id") or "", e.get("decision") or "") if x) for e in rows
        )

    if tool == "list_playbooks":
        rows = r.get("playbooks") or []
        return "Playbooks: " + ("; ".join(f"{p['name']} ({p['description']}; trigger {p['trigger']})" for p in rows) or "none") + "."

    if tool == "ping_host":
        note = f" {r['firewall_note']}." if r.get("firewall_note") else ""
        if not r.get("ok"):
            return f"{r.get('host')} did not answer from {r.get('source')} ({r.get('loss_pct', 100)}% loss).{note}"
        return f"{r.get('host')} answered from {r.get('source')}: {r.get('loss_pct')}% loss, average {r.get('rtt_avg_ms')} ms.{note}"

    if tool == "iperf_test":
        if not r.get("ok"):
            return f"Throughput test failed: {r.get('error')}"
        return f"Throughput {r.get('direction')}: {r.get('mbit')} Mbit/s ({r.get('protocol')})."

    if tool == "check_port":
        return f"{r.get('host')}:{r.get('port')} is " + ("open." if r.get("ok") else f"not reachable: {r.get('error')}.")

    if tool == "check_policy":
        return f"Policy decision for {r.get('tool')}: {r.get('decision')} ({r.get('reason')})."

    if tool == "get_interface_stats":
        return (
            f"{r['iface']}: rx {r['rx_pps']:.0f} pkt/s "
            f"({r['rx_mbit']:.2f} Mbit/s, "
            f"{r['rx_utilization_pct']}% of {r['link_mbit_assumed']:g} Mbit/s), "
            f"tx {r['tx_pps']:.0f} pkt/s ({r['tx_mbit']:.2f} Mbit/s)."
        )

    if tool in ("get_traffic_stats", "get_top_talkers"):
        src = ", ".join(
            f"{s['ip']} {s['pps']:.0f} pkt/s ({s['share_pct']}%)" + (" [blocked]" if s.get("blocked") else "")
            for s in r.get("sources", r.get("top_sources", []))[:3]
        )
        if tool == "get_top_talkers":
            return f"Top sources: {src or 'n/a'}."

        o, a = r["offered"], r["accepted"]
        if r.get("idle"):
            return f"No traffic arrived on {r.get('iface', 'the interface')} during the {r.get('window_s')} s window, so all rates are 0."
        return (
            f"Offered {o['pps']:.0f} pkt/s ({o['bps']/1e6:.1f} Mbit/s), "
            f"accepted {a['pps']:.0f} pkt/s, "
            f"dropped {r.get('dropped_pps') or 0:.0f} pkt/s. "
            f"By protocol (offered): "
            f"{({k: round(v) for k, v in (o['by_proto'] or {}).items()})}. "
            f"Top sources: {src or 'n/a'}."
        )

    if tool == "detect_anomaly":
        return (
            (
                "ANOMALY: " + "; ".join(r["reasons"])
                if r["anomalous"]
                else "No anomaly detected against the baseline."
            )
            + f" Ratios to baseline: {r['ratio_to_baseline']}."
        )

    if tool == "get_network_context":
        t = r["traffic_now"]
        if r.get("target_problem"):
            return f"WARNING: {r['target_problem']}"
        return (
            f"Server {r['server_ip']} on {r['managed_interfaces']}; "
            f"traffic {t['offered_pps']:.0f} pkt/s offered "
            f"({t['udp_pps']:.0f} UDP accepted); "
            f"{r['firewall']['assistant_rules']} assistant rule(s); "
            f"active conditions: {r['active_conditions'] or 'none'}."
        )

    if tool == "run_playbook":
        if not r.get("ran") and not r.get("dry_run"):
            return r["message"]
        steps = "; ".join(
            f"{s['tool']}: {s.get('message') or s.get('skipped') or s.get('would')}"
            for s in r.get("steps", [])
        )
        tail = ""
        if "metrics_after" in r:
            tail = (
                f" UDP accepted {r['metrics_before']['udp_pps']:.0f} -> "
                f"{r['metrics_after']['udp_pps']:.0f} pkt/s; "
                f"recovered={r.get('recovered')}."
            )
        return f"Playbook {r['playbook']}: {steps}.{tail}"

    if tool == "run_validation_suite":
        return _validation_line(r) or "Validation done."

    msg = r.get("message") or r.get("describe") or ""
    msg = msg if not msg or msg.endswith((".", "!")) else msg + "."
    return (msg + " " + _validation_line(r.get("validation"))).strip() or "OK."
