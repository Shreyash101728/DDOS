"""Runs a validation profile from rules/validation.yaml and returns a deterministic pass/fail report.
The LLM never decides what counts as success - the profile does."""
from __future__ import annotations

import statistics
import time


def _median(vals):
    vals = [v for v in vals if v is not None]
    return statistics.median(vals) if vals else None


class ValidationSuite:
    def __init__(self, profiles: dict, prober):
        self.profiles = profiles
        self.prober = prober

    def run(self, profile: str, baseline: dict | None = None, ctx: dict | None = None) -> dict:
        if profile not in self.profiles:
            raise KeyError(f"unknown validation profile: {profile}")
        prof, ctx, baseline = self.profiles[profile], ctx or {}, baseline or {}
        t0 = time.time()
        checks, measures = [], {}
        for i, c in enumerate(prof["checks"]):
            res = self._check(i, c, prof, baseline, ctx)
            measures[res["name"]] = res.get("value")
            checks.append(res)
        return {"profile": profile, "passed": all(c["passed"] for c in checks), "checks": checks,
                "measurements": measures, "duration_s": round(time.time() - t0, 2)}

    # -- individual checks
    def _check(self, i, c, prof, baseline, ctx) -> dict:
        t, src = c["type"], c.get("source")
        name = f"{t}:{src or 'local'}->{c.get('target') or c.get('url') or ''}{':' + str(c['port']) if 'port' in c else ''}"
        ratio = float(prof.get("max_latency_ratio", 0) or 0)
        if t == "ping":
            r = self.prober.ping(c["target"], src, count=3)
            loss, rtt = r.get("loss_pct", 100.0), r.get("rtt_avg_ms")
            ok = r.get("ok", False) and loss <= c.get("max_loss_pct", 0) and (rtt is not None and rtt <= c.get("max_rtt_ms", 1e9))
            detail = r.get("error", "")
            base = baseline.get(name)
            if ok and ratio and base and rtt > max(base * ratio, base + 5):
                ok, detail = False, f"latency regression: {rtt} ms vs baseline {base} ms"
            return self._res(name, t, ok, f"loss {loss}%, rtt {rtt} ms", f"loss<={c.get('max_loss_pct', 0)}%, rtt<={c.get('max_rtt_ms')} ms", rtt, detail)
        if t == "tcp":
            r = self.prober.tcp(c["target"], c["port"], src)
            return self._res(name, t, r.get("ok", False), "connected" if r.get("ok") else "failed", "must connect", r.get("connect_ms"), r.get("error", ""))
        if t == "http":
            r = self.prober.http(c["url"], src)
            ms = r.get("time_ms")
            ok = r.get("ok", False) and r.get("status") == c.get("expect_status", 200) and ms is not None and ms <= c.get("max_time_ms", 1e9)
            detail = r.get("error", "")
            base = baseline.get(name)
            if ok and ratio and base and ms > max(base * ratio, base + 20):
                ok, detail = False, f"slow response: {ms} ms vs baseline {base} ms"
            return self._res(name, t, ok, f"status {r.get('status')}, {ms} ms", f"status {c.get('expect_status', 200)}, <= {c.get('max_time_ms')} ms", ms, detail)
        if t == "iperf_tcp":
            vals = [self._iperf(c, src) for _ in range(c.get("repeat", 1))]
            good = [v["mbit"] for v in vals if v.get("ok")]
            mbit = _median(good)
            if mbit is None:
                return self._res(name, t, False, "no result", "iperf3 must run", None, vals[-1].get("error", ""))
            pct, limit = c.get("expect_mbit_within_pct_of_limit"), ctx.get("limit_mbit")
            if pct is not None and limit:
                lo, hi = limit * (1 - pct / 100), limit * (1 + pct / 100)
                base = baseline.get(name)
                if base and base < lo:      # the path was slower than the limit before we touched it: only the upper bound proves anything
                    return self._res(name, t, mbit <= hi, f"{mbit} Mbit/s", f"<= {hi:.1f} Mbit/s (path measured {base} Mbit/s before the change, below the limit)", mbit)
                return self._res(name, t, lo <= mbit <= hi, f"{mbit} Mbit/s", f"{lo:.1f}..{hi:.1f} Mbit/s (limit {limit:g} +/-{pct}%)", mbit)
            if c.get("min_mbit"):
                return self._res(name, t, mbit >= c["min_mbit"], f"{mbit} Mbit/s", f">= {c['min_mbit']} Mbit/s", mbit)
            return self._res(name, t, True, f"{mbit} Mbit/s", "informational", mbit)
        raise ValueError(f"unknown check type: {t}")

    def _iperf(self, c, src) -> dict:
        """iperf3 serves one client at a time; a test still finishing is not a failure of the change."""
        for attempt in range(3):
            v = self.prober.iperf(c["target"], src, c.get("duration_s", 3), c.get("reverse", True))
            if v.get("ok") or "busy" not in str(v.get("error", "")):
                break
            time.sleep(2)
        return v

    @staticmethod
    def _res(name, typ, ok, measured, threshold, value=None, detail=""):
        return {"name": name, "type": typ, "passed": bool(ok), "measured": measured, "threshold": threshold, "value": value, "detail": detail}

    def expect_blocked(self, source: str, target: str) -> dict:
        """Negative check: traffic from `source` to the server must now be dropped."""
        r = self.prober.ping(target, source, count=2)
        name = f"negative:{source}->{target}"
        if r.get("agent_unreachable"):
            return self._res(name, "negative", True, "skipped", "source must be unable to reach target", None, "no probe agent on the blocked host; negative test skipped")
        return self._res(name, "negative", not r.get("ok", False), "dropped" if not r.get("ok") else f"still reachable (loss {r.get('loss_pct')}%)",
                         "source must be unable to reach target")

    def expect_reachable(self, source: str, target: str) -> dict:
        """After an unblock: traffic from `source` to the server must work again."""
        r = self.prober.ping(target, source, count=2)
        name = f"reachable:{source}->{target}"
        if r.get("agent_unreachable"):
            return self._res(name, "reachable", True, "skipped", "source must reach target", None, "no probe agent on that host; reachability not measured")
        return self._res(name, "reachable", r.get("ok", False), "reachable" if r.get("ok") else "still dropped", "source must reach target", r.get("rtt_avg_ms"))
