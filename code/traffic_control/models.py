"""Models for tc bandwidth limits."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, field_validator, model_validator

from firewall.models import validate_net

IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")


class ClassMatch(BaseModel):
    protocol: Literal["tcp", "udp", "icmp"] | None = None
    dport: int | None = None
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


class TrafficClass(BaseModel):
    name: str
    rate_mbit: float
    ceil_mbit: float | None = None
    priority: int = 1
    match: ClassMatch = ClassMatch()

    @field_validator("name")
    @classmethod
    def _v_name(cls, v):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,20}", v):
            raise ValueError("class name must be alphanumeric")
        return v

    @field_validator("rate_mbit")
    @classmethod
    def _v_rate(cls, v):
        if v <= 0:
            raise ValueError("rate must be positive")
        return v

    @field_validator("priority")
    @classmethod
    def _v_prio(cls, v):
        if not 0 <= v <= 7:
            raise ValueError("priority must be 0..7")
        return v


class BandwidthLimit(BaseModel):
    interface: str
    rate_mbit: float
    classes: list[TrafficClass] = []

    @field_validator("interface")
    @classmethod
    def _v_iface(cls, v):
        if not IFACE_RE.match(v):
            raise ValueError("invalid interface name")
        return v

    @field_validator("rate_mbit")
    @classmethod
    def _v_rate(cls, v):
        if v <= 0:
            raise ValueError("rate must be positive")
        return v

    @model_validator(mode="after")
    def _v_classes(self):
        if self.classes:
            names = [c.name for c in self.classes]
            if len(set(names)) != len(names):
                raise ValueError("duplicate class names")
            non_default = [c for c in self.classes if c.name != "default"]
            for c in non_default:
                if c.match.protocol is None and c.match.dport is None and c.match.src is None:
                    raise ValueError(f"class {c.name} has no match; only 'default' may match everything")
        return self

    @property
    def sum_class_rates(self) -> float:
        return sum(c.rate_mbit for c in self.classes)
