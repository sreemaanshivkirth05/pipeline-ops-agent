"""Request and response shapes. These are the OpenAPI contract."""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from api.passwords import MAX_LENGTH, MIN_LENGTH


class _In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginIn(_In):
    username: str = Field(min_length=1, max_length=63)
    password: str = Field(min_length=1, max_length=MAX_LENGTH)


class PasswordIn(_In):
    current_password: str = Field(min_length=1, max_length=MAX_LENGTH)
    new_password: str = Field(min_length=MIN_LENGTH, max_length=MAX_LENGTH)


class DecisionIn(_In):
    decision: Literal["approve", "reject"]
    note: str | None = Field(None, max_length=1000)


class InvestigationIn(_In):
    logical_date: date | None = Field(None, description="Defaults to today.")
    scenario: str | None = Field(
        None, max_length=80,
        description="Inject a simulated failure first. This CLEARS all incident history "
                    "and is refused in production.")


class SessionOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: datetime


class UserOut(BaseModel):
    username: str
    display_name: str
    role: Literal["viewer", "operator"]
    approver: str | None = Field(description="The approver this user acts as, if any.")
    max_risk: str | None = Field(description="The riskiest action they may approve.")
    expires_at: datetime


class IncidentSummary(BaseModel):
    incident_id: str
    logical_date: date
    opened_at: datetime
    closed_at: datetime | None
    status: str
    severity: str
    paged_pipeline: str | None
    root_cause_label: str | None
    root_cause_pipeline: str | None
    confidence: float | None
    assigned_team: str | None
    assigned_engineer: str | None
    escalated: bool
    injection_detected: bool


class ActionSummary(BaseModel):
    action_id: int
    incident_id: str
    action_type: str
    target_pipeline: str | None
    risk_level: str
    is_reversible: bool
    rationale: str
    approval_status: str
    proposed_at: datetime
    proposed_by: str
    expires_at: datetime | None
    approved_by: str | None
    approved_at: datetime | None
    executed_at: datetime | None


class ActionEvent(BaseModel):
    event_id: int
    event_type: str
    actor: str
    note: str | None
    created_at: datetime


class ActionDetail(ActionSummary):
    action_payload: dict[str, Any]
    rejection_note: str | None
    execution_result: dict[str, Any] | None
    events: list[ActionEvent]


class ToolCall(BaseModel):
    tool_name: str
    called_at: datetime
    duration_ms: int | None
    result_rows: int | None
    ok: bool
    error: str | None


class IncidentDetail(IncidentSummary):
    reasoning: str | None
    escalation_reason: str | None
    injection_details: str | None
    actions: list[ActionSummary]
    tool_calls: list[ToolCall]


class IncidentPage(BaseModel):
    items: list[IncidentSummary]
    next_cursor: str | None


class JobOut(BaseModel):
    job_id: UUID
    kind: Literal["investigate", "execute"]
    status: Literal["queued", "running", "succeeded", "failed"]
    logical_date: date | None
    scenario: str | None
    action_id: int | None
    incident_id: str | None
    requested_by: str
    attempts: int
    result: dict[str, Any] | None
    error: str | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class DecisionOut(BaseModel):
    action_id: int
    outcome: Literal["approved", "rejected"]
    actor: str
    job_id: UUID | None = Field(description="The execution job, when approved.")


class PipelineOut(BaseModel):
    pipeline_name: str
    domain: str
    layer: str
    target_table: str
    schedule_cron: str
    sla_tier: str
    owner_team: str


class ChainOut(BaseModel):
    ok: bool
    proposals_checked: int
    first_bad_action_id: int | None
    events_checked: int
    first_bad_event_id: int | None


class ScenarioOut(BaseModel):
    id: str
    title: str
    family: str
