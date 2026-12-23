"""Pydantic models for audit data exchanged by the demo API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class AuditEvent(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    ts: datetime | str
    actor_id: str
    action: str
    resource_id: str
    pii_fields: list[str] | str = Field(default_factory=list)
    row_count: int = 0
    result: str = "success"
    prev_hash: str
    hash: str
    actor_roles: str | None = None
    context: str | dict[str, Any] | None = None


class ViolationItem(BaseModel):
    violation_id: str
    ts: datetime | str
    rule_id: str
    rule_name: str
    severity: str
    actor_id: str
    event_ids: list[str] | str = Field(default_factory=list)
    action_taken: str
    status: str = "open"
    ai_explanation: str | None = None


class RuleItem(BaseModel):
    rule_id: str
    name: str
    enabled: bool = True
    mode: Literal["active", "shadow"] = "active"
    severity: str
    condition_json: dict[str, Any] | str = Field(default_factory=dict)
    actions: list[str] | str = Field(default_factory=list)


class VerifyResponse(BaseModel):
    valid: bool
    checked_count: int
    latest_hash: str | None = None
    broken_at_id: str | None = None
    expected_hash: str | None = None
    actual_hash: str | None = None


class VerifyRequest(BaseModel):
    tamper_row_id: str | None = None

