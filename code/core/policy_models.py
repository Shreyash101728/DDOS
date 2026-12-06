"""Pydantic models that validate the YAML policy files at startup (the server refuses to start on a bad policy)."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class _Base(BaseModel):
    model_config = ConfigDict(extra="allow")


class Management(_Base):
    interface: str = "eth0"
    mcp_port: int = 8000
    admin_hosts: list[str] = []


class Limits(_Base):
    max_block_prefix: int = Field(24, ge=0, le=32)
    min_bandwidth_mbit: float = 1
    max_bandwidth_mbit: float = 1000
    max_active_agent_rules: int = 50
    default_block_duration_s: int = 3600
    auto_revert_timeout_s: int = 60
    pending_confirmation_ttl_s: int = 120


class PolicyFile(_Base):
    version: int = 1
    mode: Literal["enforce", "audit_only"] = "enforce"
    managed_interfaces: list[str]
    management: Management = Management()
    limits: Limits = Limits()
    allowed_test_targets: list[str] = []


class ProtectedIP(_Base):
    ip: str
    reason: str = ""


class ProtectedPort(_Base):
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    reason: str = ""


class CriticalService(_Base):
    port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    never: list[str] = []


class ProtectedFile(_Base):
    protected: "ProtectedBody"


class ProtectedBody(_Base):
    ips: list[ProtectedIP] = []
    ports: list[ProtectedPort] = []
    critical_services: dict[str, CriticalService] = {}
    never_throttle: list[dict] = []


ProtectedFile.model_rebuild()


class ActionRule(_Base):
    decision: Literal["allow", "allow_with_validation", "require_confirmation", "deny"]
    validation_profile: str | None = None
    bounds: dict = {}
    deny_if: list = []
    confirm_if: list = []


class ActionsFile(_Base):
    actions: dict[str, ActionRule]
    default: Literal["deny"] = "deny"          # only default-deny is allowed


class ValidationFile(_Base):
    profiles: dict[str, dict]


class PlaybooksFile(_Base):
    conditions: dict[str, dict]
    playbooks: list[dict]
