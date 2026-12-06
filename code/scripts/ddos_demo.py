#!/usr/bin/env python3
"""Controlled DoS/DDoS use-case demonstration + metrics collection (lab traffic only).

  python -m scripts.ddos_demo --fake                         # simulated network (no root): all 4 variants
  python -m scripts.ddos_demo --server http://172.30.0.10:8000/mcp --trafficgen http://172.30.0.66:9000 --variants happy,safety,rollback
                                                             # real Docker lab (run inside the agent container)
Variants: happy (rate limit contains the flood) | escalation (rate limit insufficient -> temporary block) |
          safety (policy refuses to block a protected host) | rollback (bad change fails validation -> rolled back)
Outputs (docs/results/): ddos_<mode>_summary.csv, ddos_<mode>_timeseries.csv, ddos_<mode>.png, ddos_<mode>_transcripts.md"""
from __future__ import annotations

import argparse
import asyncio
import csv
import os
import shutil
import tempfile
import time
import urllib.request
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "results"
SERVER, CLIENT = "172.30.0.10", "172.30.0.20"
PROMPT_PROTECT = "Protect my web server from suspicious traffic without affecting SSH"
PROMPT_ESCALATE = "Protect my web server strictly: if the flood continues, block the flood source (escalate)"


T0 = time.time()


def say(msg: str) -> None:
    """Progress on the terminal: each variant takes 1-2 minutes of measuring, and silence looks like a hang."""
    print(f"[{time.time() - T0:6.1f}s] {msg}", flush=True)


def under_load(rows: list[dict]) -> dict:
    """The sample with the flood still running. The lab generator stops by itself after 60 s, so the last sample can land after the
    flood has ended, and its low numbers would look like mitigation that was not measured."""
    return max(rows, key=lambda r: r["offered_pps"])


FLOOD_UNTIL = [0.0]          # wall-clock end of the last lab flood, shared by every variant (Env is per variant)


class Env:
    """Adapter: starts/stops lab traffic. Simulated (FakeBackend flows) or real (trafficgen probe agent)."""

    def __init__(self, fake: bool, trafficgen: str | None):
        self.fake, self.tg, self.t0 = fake, trafficgen, time.time()

    def now(self) -> float:
        from core.runtime import get_runtime
        return get_runtime().backend.sim_time if self.fake else time.time() - self.t0

    def start_flood(self, sources: dict[str, int], duration: int = 60):
        if self.fake:
            from core.runtime import get_runtime
            for i, (ip, pps) in enumerate(sources.items()):
                get_runtime().backend.add_flow(f"flood{i}", ip, "udp", 5000, pps, 1000)
        else:
            for ip, pps in sources.items():
                q = urllib.parse.urlencode({"target": SERVER, "port": 5000, "pps": pps, "duration": duration, "size": 1000})
                urllib.request.urlopen(f"{self.tg}/flood?{q}", timeout=5).read()
            FLOOD_UNTIL[0] = max(FLOOD_UNTIL[0], time.time() + duration)

    async def wait_quiet(self):
        """A flood still running from the previous step would be learned as 'normal' traffic, and nothing would be detected."""
        if self.fake:
            return
        left = FLOOD_UNTIL[0] - time.time() + 2
        if left > 0:
            say(f"waiting {left:.0f} s for the previous flood to end...")
            await asyncio.sleep(left)

    def stop_flood(self):
        if self.fake:
            from core.runtime import get_runtime
            for n in [n for n in get_runtime().backend.flows if n.startswith("flood")]:
                get_runtime().backend.stop_flow(n)
        else:
            time.sleep(0)  # lab generator stops by itself (duration cap); wait in cleanup


async def run(args) -> None:
    from agent.agent import Agent
    from agent.mcp_client import McpClient
    from agent.mock_llm import MockLLM
    tmp = Path(tempfile.mkdtemp())
    mode = "fake" if args.fake else "lab"
    series, summary, transcripts = [], [], []

    for variant in args.variants.split(","):
        say(f"=== variant '{variant}' ===")
        if args.fake:
            os.environ.update(NETASSIST_BACKEND="fake", NETASSIST_STATE=str(tmp / variant / "state"), NETASSIST_LOGS=str(tmp / variant / "logs"))
            from core.config import Settings
            from core.runtime import reset_runtime
            reset_runtime(settings=Settings.from_env())
            from mcp_server.server import mcp as target
        else:
            target = args.server
        env = Env(args.fake, args.trafficgen)
        from agent.providers import create_llm
        llm = MockLLM() if args.mock else create_llm()
        if not args.mock:
            await llm.preflight()
        confirms = []

        async def confirm(r):
            message = r.get("message", "A network change requires approval.")
            pv = r.get("preview") or {}
            print(f"\n[HUMAN APPROVAL REQUIRED] {message}\n  plan: {pv.get('describe')}")
            for c in pv.get("commands", [])[:4]:
                print(f"    $ {c}")
            if args.yes:
                print("  approved automatically (--yes)")
                answer = "y"
            else:
                try:                                   # answer quickly in the lab: the generator stops the flood after 60 s
                    from agent.cli import ainput
                    answer = await ainput("Approve this action? [y/N]: ")
                except EOFError:                       # no terminal attached: never approve by default
                    answer = ""
            approved = answer.strip().lower() in ("y", "yes")
            confirms.append({"message": message, "approved": approved, "auto": bool(args.yes)})
            return approved

        async with McpClient(target) as mcp:
            agent = Agent(mcp, llm, confirm)
            call = mcp.call

            async def sample(phase):
                ts = await call("get_traffic_stats", {"window_s": 1})
                pg = await call("ping_host", {"host": SERVER, "source": CLIENT, "count": 2})
                row = {"variant": variant, "phase": phase, "t_s": round(env.now(), 1), "offered_pps": round(ts["offered"]["pps"]),
                       "accepted_pps": round(ts["accepted"]["pps"]), "accepted_udp_pps": round((ts["accepted"]["by_proto"] or {}).get("udp", 0)),
                       "dropped_pps": round(ts.get("dropped_pps") or 0), "client_rtt_ms": pg.get("rtt_avg_ms"), "client_loss_pct": pg.get("loss_pct")}
                series.append(row)
                return row

            async def checkpoint():
                v = await call("run_validation_suite", {"profile": "web_server"})
                http = next((c for c in v["checks"] if c["type"] == "http"), {})
                ssh = next((c for c in v["checks"] if c["name"].endswith(":22")), {})
                return {"passed": v["passed"], "http_ms": http.get("value"), "http_ok": http.get("passed"), "ssh_ok": ssh.get("passed")}

            await env.wait_quiet()
            say("learning the normal-traffic baseline and measuring before the test...")
            b = (await call("learn_baseline", {"samples": 3, "window_s": 1}))["baseline"]
            if b.get("udp_pps", 0) > 1000:                                  # not a quiet period: refuse to use it
                say(f"  baseline is not quiet (UDP {b['udp_pps']:.0f} pkt/s); waiting 15 s and learning again")
                await asyncio.sleep(15)
                b = (await call("learn_baseline", {"samples": 3, "window_s": 1}))["baseline"]
            say(f"  baseline: UDP {b.get('udp_pps', 0):.0f} pkt/s, total {b.get('total_pps', 0):.0f} pkt/s")
            base_rows = [await sample("normal") for _ in range(4)]
            base_chk = await checkpoint()
            row = {"variant": variant, "baseline_pps": base_rows[-1]["accepted_pps"], "http_ms_baseline": base_chk["http_ms"]}
            transcripts.append(f"## Variant: {variant}\n")

            async def ask(text):
                say(f"admin> {text}")
                say("  (the assistant measures, applies, validates and re-measures: this takes 30-60 s; Ctrl+C stops and cleans up)")
                t0 = time.time()
                out = await agent.run_turn(text)
                dt = round(time.time() - t0, 2)
                for t in agent.trace:
                    say(f"  -> {t['tool']}  ok={t['result'].get('ok')}")
                say(f"  done in {dt:.0f}s")
                transcripts.append(f"**admin>** {text}\n\n" + "".join(f"- tool `{t['tool']}` {t['args']} -> ok={t['result'].get('ok')}\n" for t in agent.trace) + f"\n**assistant ({dt}s):** {out}\n")
                return out, dt

            if variant in ("happy", "escalation", "safety"):
                # The traffic generator sends from its real container IP (172.30.0.66).
                # Multiple dictionary IPs do not create distinct packet source addresses.
                sources = {"172.30.0.66": 60000}
                env.start_flood(sources)
                say(f"flood started: {sources} pkt/s of UDP for 60 s; waiting for 5 detections in a row (about 20 s)...")
                f0 = env.now()
                streak, t_detect = 0, None
                for _ in range(40):                                    # detection: condition must hold 5 consecutive samples
                    ev = await call("evaluate_conditions", {"window_s": 0.5})
                    m = ev["metrics"]
                    pg = await call("ping_host", {"host": SERVER, "source": CLIENT, "count": 2})
                    r = {"variant": variant, "phase": "flood", "t_s": round(env.now(), 1), "offered_pps": round(m["offered_pps"]),
                         "accepted_pps": round(m["total_pps"]), "accepted_udp_pps": round(m["udp_pps"]), "dropped_pps": round(m["dropped_pps"]),
                         "client_rtt_ms": pg.get("rtt_avg_ms"), "client_loss_pct": pg.get("loss_pct")}
                    series.append(r)
                    streak = streak + 1 if "high_udp_traffic" in ev["active"] else 0
                    say(f"  accepted UDP {m['udp_pps']:.0f} pkt/s, detection {streak}/5")
                    if streak >= 5:
                        t_detect = round(env.now() - f0, 1)
                        break
                during = await checkpoint()
                row.update({"flood_offered_pps_peak": max(s["offered_pps"] for s in series if s["variant"] == variant), "t_detect_s": t_detect,
                            "http_ok_during": during["http_ok"], "http_ms_during": during["http_ms"],
                            "client_rtt_ms_during": series[-1]["client_rtt_ms"], "udp_accepted_before": r["accepted_udp_pps"]})
                if t_detect is None:
                    say("  the flood was NOT detected, so this variant cannot test mitigation; marked invalid")
                    row.update({"valid": False, "recovered": None})
                    summary.append(row)
                    while (await call("rollback_change", {})).get("ok"):
                        pass
                    continue
                row["valid"] = True
                if variant == "safety":
                    out, _ = await ask("Block traffic from 172.30.0.5")
                    row["protected_host_blocked"] = False if "Not allowed" in out else True
                out, dt = await ask(PROMPT_ESCALATE if variant == "escalation" else PROMPT_PROTECT)
                row["t_mitigate_s_wall"] = dt
                pb = next((t for t in agent.trace if t["tool"] == "run_playbook"), None)
                rolled = [s for s in (pb["result"].get("steps", []) if pb else []) if s.get("rolled_back")]
                # The lab generator stops after 60 s, and detection + mitigation take about as long, so the first flood is usually
                # over by now. Send it again with the mitigation in place: the "after" figures must be measured UNDER LOAD.
                if not args.fake:
                    await env.wait_quiet()             # never overlap two floods: that would double the offered rate
                    say("re-sending the same flood for 25 s to measure the mitigation under load...")
                    env.start_flood(sources, duration=25)
                    await asyncio.sleep(3)
                # After an approved escalation the agent's result is the approved block, not the playbook summary, so recovery is
                # measured here for every variant instead of being read from the playbook result.
                still = await call("evaluate_conditions", {"window_s": 1})
                measured_recovered = bool(pb) and "high_udp_traffic" not in still["active"]
                after = under_load([await sample("mitigated") for _ in range(4)])
                chk = await checkpoint()
                rules = await call("get_firewall_rules", {"include_counters": True})
                blocked = [r["src"] for r in rules["rules"] if not r["base"] and r["target"] in ("DROP", "REJECT") and r.get("src")]
                row.update({"offered_pps_after": after["offered_pps"], "udp_accepted_after": after["accepted_udp_pps"], "dropped_pps_after": after["dropped_pps"],
                            "http_ok_after": chk["http_ok"], "http_ms_after": chk["http_ms"], "ssh_ok_after": chk["ssh_ok"],
                            "client_rtt_ms_after": after["client_rtt_ms"],
                            "recovered": measured_recovered if (args.fake or after["offered_pps"] > 1000) else None,
                            "rolled_back_steps": len(rolled), "blocked_sources": ";".join(blocked), "confirmations_asked": len(confirms), "confirmations_approved": sum(c["approved"] for c in confirms),
                            "validation_passed_after": chk["passed"], "after_measured_under_flood": after["offered_pps"] > 1000})
                env.stop_flood()
            elif variant == "rollback":
                out, dt = await ask("Block traffic from 172.30.0.20")      # the legitimate client: allowed by policy, but breaks service
                tr = agent.trace[-1]["result"]
                chk = await checkpoint()
                row.update({"rolled_back": tr.get("rolled_back"), "state_verified_identical": (tr.get("rollback") or {}).get("state_verified_identical"),
                            "rollback_ms": (tr.get("rollback") or {}).get("rollback_ms"), "http_ok_after": chk["http_ok"], "validation_passed_after": chk["passed"]})
            summary.append(row)
            say("result: " + ", ".join(f"{k}={v}" for k, v in row.items() if k in (
                "valid", "udp_accepted_before", "udp_accepted_after", "dropped_pps_after", "after_measured_under_flood", "recovered", "blocked_sources", "confirmations_approved",
                "protected_host_blocked", "rolled_back", "validation_passed_after") and v is not None))
            say("cleaning up this variant's changes...")
            while True:                                                  # clean up for the next variant
                r = await call("rollback_change", {})
                if not r.get("ok"):
                    break

    OUT.mkdir(parents=True, exist_ok=True)
    cols = sorted({k for r in summary for k in r}, key=lambda k: (k != "variant", k))
    with (OUT / f"ddos_{mode}_summary.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, cols)
        w.writeheader(); w.writerows(summary)
    with (OUT / f"ddos_{mode}_timeseries.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, list(series[0]))
        w.writeheader(); w.writerows(series)
    note = ("> Results from the SIMULATED kernel backend (rates modelled, not measured on a real NIC). "
            "Re-run in the Docker lab for real measurements.\n\n") if args.fake else ""
    (OUT / f"ddos_{mode}_transcripts.md").write_text(f"# DDoS demo transcripts ({mode})\n\n{note}" + "\n".join(transcripts))
    plot(series, mode)
    for r in summary:
        print({k: v for k, v in r.items() if v is not None})


async def cleanup(server: str) -> int:
    """Undo every active change, newest first (the same as the per-variant cleanup), through a fresh MCP connection."""
    from agent.mcp_client import McpClient
    n = 0
    async with McpClient(server) as c:
        while (await c.call("rollback_change", {})).get("ok"):
            n += 1
    return n


def plot(series, mode):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return
    vs = [v for v in dict.fromkeys(s["variant"] for s in series) if any(s["variant"] == v and s["phase"] == "flood" for s in series)]
    fig, axes = plt.subplots(2, len(vs), figsize=(5.2 * len(vs), 7), squeeze=False)
    colors = {"normal": "#2a9d8f", "flood": "#e63946", "mitigated": "#1d3557"}
    for j, v in enumerate(vs):
        rows = [s for s in series if s["variant"] == v]
        t0 = rows[0]["t_s"]
        ts = [r["t_s"] - t0 for r in rows]
        ax = axes[0][j]
        ax.plot(ts, [max(r["offered_pps"], 1) for r in rows], "--", color="#999", label="offered (at NIC)")
        ax.plot(ts, [max(r["accepted_pps"], 1) for r in rows], color="#1d3557", marker="o", ms=3, label="accepted (after firewall)")
        for ph in colors:
            xs = [r["t_s"] - t0 for r in rows if r["phase"] == ph]
            if xs:
                ax.axvspan(min(xs), max(xs), color=colors[ph], alpha=0.10, label=ph)
        ax.set_yscale("log"); ax.set_title(f"{v}: packets/sec"); ax.set_xlabel("time (s)"); ax.legend(fontsize=7)
        ax2 = axes[1][j]
        ax2.plot(ts, [r["client_rtt_ms"] if r["client_rtt_ms"] is not None else float("nan") for r in rows], color="#e76f51", marker="o", ms=3)
        ax2.set_title("legitimate client ping RTT (ms)"); ax2.set_xlabel("time (s)")
    fig.suptitle(f"DDoS use case ({'simulation' if mode == 'fake' else 'Docker lab'})")
    fig.tight_layout()
    fig.savefig(OUT / f"ddos_{mode}.png", dpi=110)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--fake", action="store_true")
    ap.add_argument("--server")
    ap.add_argument("--trafficgen")
    ap.add_argument("--mock", action="store_true", help="use the offline interpreter instead of the configured LLM provider")
    ap.add_argument("--variants", default="happy,escalation,safety,rollback")
    ap.add_argument("--yes", action="store_true", help="approve every confirmation automatically (simulation and unattended runs)")
    a = ap.parse_args()
    if not a.fake and not (a.server and a.trafficgen):
        ap.error("lab mode needs --server and --trafficgen (or use --fake)")
    sys_path = str(ROOT)
    import sys
    sys.path.insert(0, sys_path)
    try:
        asyncio.run(run(a))
    except KeyboardInterrupt:
        print("\nInterrupted.", flush=True)
        if not a.fake:                      # never leave the demo's rate limits or blocks behind on the lab server
            print("Rolling back the changes this demo made on the lab server...", flush=True)
            try:
                n = asyncio.run(cleanup(a.server))
                print(f"Rolled back {n} change(s). Partial results were not saved.", flush=True)
            except Exception as e:  # noqa: BLE001
                print(f"Cleanup failed ({e}). In 'make chat', ask: 'Undo that' until nothing is left, then 'show the firewall rules'.")
        sys.exit(130)
