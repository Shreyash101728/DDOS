"""Threshold/baseline detector: evaluates the named conditions from rules/playbooks.yaml against metrics.
Explainable by design (every trigger states the metric, value and threshold). No ML."""
from __future__ import annotations

import re

_EXPR = re.compile(r"^baseline\.(\w+)\s*\*\s*([0-9.]+)$")
_OPS = {">": lambda a, b: a > b, ">=": lambda a, b: a >= b, "<": lambda a, b: a < b, "<=": lambda a, b: a <= b}


def _threshold(when: dict, baseline: dict) -> float:
    thr = float(when.get("value", 0))
    if "value_expr" in when:
        m = _EXPR.match(when["value_expr"])
        if not m or m.group(1) not in baseline:
            raise ValueError(f"unsupported value_expr: {when['value_expr']}")  # never eval() policy text
        thr = float(baseline[m.group(1)]) * float(m.group(2))
    return max(thr, float(when.get("min_value", 0)))


def evaluate_condition(name: str, cond: dict, metrics: dict, baseline: dict) -> dict:
    when = cond["when"]
    metric = when["metric"]
    value = metrics.get(metric, 0) or 0
    thr = _threshold(when, baseline)
    triggered = _OPS[when.get("operator", ">")](value, thr)
    gate = when.get("min_value_metric") or {}
    if triggered and any((metrics.get(k, 0) or 0) < v for k, v in gate.items()):
        triggered = False
    return {"triggered": bool(triggered), "metric": metric, "value": value, "threshold": round(thr, 2),
            "reason": f"{metric}={value} {'>' if triggered else '<='} {round(thr, 2)}", "description": cond.get("description", "")}


def evaluate_all(conditions: dict, metrics: dict, baseline: dict) -> dict:
    return {n: evaluate_condition(n, c, metrics, baseline) for n, c in conditions.items()}
