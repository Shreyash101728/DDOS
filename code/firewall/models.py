"""Validated data models for firewall rules and rate limits. Nothing reaches iptables unvalidated."""
from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, field_validator, model_validator

from .parse import norm_net, parse_rate, rate_to_iptables

Protocol = Literal["tcp", "udp", "icmp", "any"]


def validate_net(value: str | None) -> str | None:
    """IPv4 address or CIDR only; returns canonical CIDR string."""
    if value is None:
        return None
    if not isinstance(value, str) or not re.fullmatch(r"[0-9./]{7,18}", value.strip()):
        raise ValueError(f"invalid IPv4 address or CIDR: {value!r}")
    net = ipaddress.ip_network(value.strip(), strict=False)
    if net.version != 4:
        raise ValueError("only IPv4 is supported")
    return str(net)


def _match(src, protocol, dport) -> list[str]:
    spec: list[str] = []
    if src:
        spec += ["-s", src]
    if protocol != "any":
        spec += ["-p", protocol]
    if dport:
        spec += ["--dport", str(dport)]
    return spec


def _tag(tag: str) -> list[str]:
    return ["-m", "comment", "--comment", tag]


class FirewallRule(BaseModel):
    action: Literal["ACCEPT", "DROP", "REJECT"]
    protocol: Protocol = "any"
    src: str | None = None
    dst: str | None = None
    dport: int | None = None
    from_source_only: bool = False     # match only traffic the source sends in flows IT opened; see IptablesWrapper.base_specs

    @field_validator("src", "dst")
    @classmethod
    def _v_net(cls, v):
        return validate_net(v)

    @field_validator("dport")
    @classmethod
    def _v_port(cls, v):
        if v is not None and not (1 <= v <= 65535):
            raise ValueError("port must be 1..65535")
        return v

    @model_validator(mode="after")
    def _v_combo(self):
        if self.dport is not None and self.protocol not in ("tcp", "udp"):
            raise ValueError("a port needs protocol tcp or udp")
        return self

    def to_spec(self, tag: str) -> list[str]:
        spec = _match(self.src, self.protocol, self.dport)
        if self.dst:
            spec += ["-d", self.dst]
        if self.from_source_only:
            spec += ["-m", "conntrack", "--ctdir", "ORIGINAL"]
        return spec + _tag(tag) + ["-j", self.action]


class RateLimit(BaseModel):
    protocol: Literal["tcp", "udp", "icmp"]
    dport: int | None = None
    rate: str | int | float                       # '500/second' or packets per second
    burst: int | None = None
    per_source: bool = True
    mode: Literal["packets", "new_connections", "max_connections"] = "packets"
    src: str | None = None

    @field_validator("src")
    @classmethod
    def _v_src(cls, v):
        return validate_net(v)

    @field_validator("dport")
    @classmethod
    def _v_port(cls, v):
        if v is not None and not (1 <= v <= 65535):
            raise ValueError("port must be 1..65535")
        return v

    @model_validator(mode="after")
    def _v_combo(self):
        if self.dport is not None and self.protocol == "icmp":
            raise ValueError("icmp has no ports")
        if self.mode != "packets" and self.protocol != "tcp":
            raise ValueError("connection modes need protocol tcp")
        pps = self.rate_pps
        if pps <= 0:
            raise ValueError("rate must be positive")
        return self

    @property
    def rate_pps(self) -> float:
        return parse_rate(self.rate)

    def to_specs(self, change_id: str) -> list[list[str]]:
        tag = f"netassist:{change_id}"
        name = "na" + re.sub(r"[^A-Za-z0-9]", "", change_id)[-12:]
        pps = self.rate_pps
        rate = rate_to_iptables(pps)
        burst = str(self.burst or max(5, int(pps * 2)))
        m = _match(self.src, self.protocol, self.dport)
        if self.mode == "max_connections":
            return [m + ["-m", "connlimit", "--connlimit-above", str(int(pps)), "--connlimit-mask", "32"]
                    + _tag(tag) + ["-j", "REJECT", "--reject-with", "tcp-reset"]]
        if self.mode == "new_connections":
            m = m + ["--syn"]
        if self.per_source:
            return [m + ["-m", "hashlimit", "--hashlimit-name", name, "--hashlimit-mode", "srcip",
                         "--hashlimit-above", rate, "--hashlimit-burst", burst] + _tag(tag) + ["-j", "DROP"]]
        return [m + ["-m", "limit", "--limit", rate, "--limit-burst", burst] + _tag(tag) + ["-j", "RETURN"],
                m + _tag(tag) + ["-j", "DROP"]]
