"""Lifecycle API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import (
    AuthSource,
    EnabledStatus,
    EventDisposition,
    EventRisk,
    LifecycleEventType,
    Platform,
    PrincipalType,
    PrivilegeClass,
)

HUMAN_DISPOSITIONS = {
    EventDisposition.expected_provisioned,
    EventDisposition.unauthorized_revoked,
    EventDisposition.false_positive_rename,
    EventDisposition.accepted_risk,
}


class LifecycleEventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    account_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    account_name: str
    previous_account_name: str | None = None
    auth_source: AuthSource
    platform: Platform
    native_id: str | None = None
    event_type: LifecycleEventType
    detected_at: datetime
    privilege_classification_at_event: PrivilegeClass
    is_privileged_at_event: bool
    principal_type_at_event: PrincipalType
    enabled_status_at_event: EnabledStatus
    asset_criticality_at_event: str | None = None
    asset_environment_at_event: str | None = None
    risk_at_event: EventRisk
    collection_mode: str | None = None
    disposition: EventDisposition
    disposition_at: datetime | None = None
    disposition_by: str | None = None
    disposition_note: str | None = None
    ticket_reference: str | None = None


class DispositionRequest(BaseModel):
    disposition: EventDisposition
    note: str | None = None
    ticket_reference: str | None = Field(default=None, max_length=128)

    @field_validator("disposition")
    @classmethod
    def _must_be_a_human_verdict(cls, value: EventDisposition) -> EventDisposition:
        if value not in HUMAN_DISPOSITIONS:
            allowed = ", ".join(sorted(item.value for item in HUMAN_DISPOSITIONS))
            raise ValueError(f"disposition must be one of: {allowed}")
        return value


class BulkDispositionRequest(DispositionRequest):
    event_ids: list[uuid.UUID] = Field(min_length=1, max_length=500)

    @field_validator("event_ids")
    @classmethod
    def _must_not_contain_duplicates(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(value) != len(set(value)):
            raise ValueError("event_ids must not contain duplicates")
        return value
