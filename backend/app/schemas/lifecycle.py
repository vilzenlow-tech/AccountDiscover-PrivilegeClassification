"""Lifecycle API schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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
    asset_id_at_event: uuid.UUID
    asset_hostname_at_event: str
    asset_ip_address_at_event: str | None = None
    account_name: str
    previous_account_name: str | None = None
    auth_source: AuthSource
    platform: Platform
    native_id: str | None = None
    event_type: LifecycleEventType
    detected_at: datetime
    job_id: uuid.UUID | None = None
    job_target_id: uuid.UUID | None = None
    connector_agent_job_id: uuid.UUID | None = None
    connector_agent_result_id: uuid.UUID | None = None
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
    suppressed_by_rule_id: uuid.UUID | None = None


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


_EXPECTED_ACCOUNT_SCOPES = {"global", "platform", "asset", "asset_group", "tag"}


def _timezone_aware(value: datetime | None) -> datetime | None:
    if value is not None and (value.tzinfo is None or value.utcoffset() is None):
        raise ValueError("expires_at must include a timezone offset")
    return value


class ExpectedAccountRuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=255)
    description: str | None = None
    scope: str = "global"
    target: dict[str, Any] = Field(default_factory=dict)
    account_name_glob: str = Field(min_length=1, max_length=255)
    match_principal_types: list[PrincipalType] | None = None
    approved_by: str = Field(min_length=1, max_length=255)
    expires_at: datetime | None = None

    @field_validator("name", "account_name_glob", "approved_by")
    @classmethod
    def _must_not_be_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("value must not be blank")
        return value

    @field_validator("scope")
    @classmethod
    def _known_scope(cls, value: str) -> str:
        if value not in _EXPECTED_ACCOUNT_SCOPES:
            allowed = ", ".join(sorted(_EXPECTED_ACCOUNT_SCOPES))
            raise ValueError(f"scope must be one of: {allowed}")
        return value

    @field_validator("match_principal_types")
    @classmethod
    def _unique_principal_types(
        cls, value: list[PrincipalType] | None
    ) -> list[PrincipalType] | None:
        if value is not None and len(value) != len(set(value)):
            raise ValueError("match_principal_types must not contain duplicates")
        return value

    @field_validator("expires_at")
    @classmethod
    def _aware_expiry(cls, value: datetime | None) -> datetime | None:
        return _timezone_aware(value)

    @model_validator(mode="after")
    def _valid_target_for_scope(self):
        target = self.target
        if self.scope == "global":
            if target:
                raise ValueError("global scope target must be empty")
            return self
        if self.scope == "platform":
            if set(target) != {"platform"}:
                raise ValueError("platform scope target must contain only platform")
            try:
                Platform(target["platform"])
            except (TypeError, ValueError) as exc:
                raise ValueError("target platform is invalid") from exc
            return self
        if self.scope == "asset":
            if set(target) != {"asset_id"}:
                raise ValueError("asset scope target must contain only asset_id")
            try:
                asset_id = uuid.UUID(str(target["asset_id"]))
            except (AttributeError, TypeError, ValueError) as exc:
                raise ValueError("target asset_id must be a UUID") from exc
            self.target = {"asset_id": str(asset_id)}
            return self
        if self.scope == "asset_group":
            asset_ids = target.get("asset_ids")
            if set(target) != {"asset_ids"} or not isinstance(asset_ids, list) or not asset_ids:
                raise ValueError("asset_group target must contain a non-empty asset_ids list")
            if len(asset_ids) > 500:
                raise ValueError("asset_group target must contain at most 500 asset_ids")
            try:
                parsed = [uuid.UUID(str(asset_id)) for asset_id in asset_ids]
            except (AttributeError, TypeError, ValueError) as exc:
                raise ValueError("target asset_ids must contain UUIDs") from exc
            if len(parsed) != len(set(parsed)):
                raise ValueError("target asset_ids must not contain duplicates")
            self.target = {"asset_ids": [str(asset_id) for asset_id in parsed]}
            return self

        if set(target) != {"key", "value"}:
            raise ValueError("tag scope target must contain only key and value")
        key, value = target["key"], target["value"]
        if not isinstance(key, str) or not key.strip() or len(key) > 255:
            raise ValueError("tag target key must be a non-empty string up to 255 characters")
        if not isinstance(value, str) or not value.strip() or len(value) > 255:
            raise ValueError("tag target value must be a non-empty string up to 255 characters")
        return self


class ExpectedAccountRuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = None
    account_name_glob: str | None = Field(default=None, min_length=1, max_length=255)
    expires_at: datetime | None = None
    active: bool | None = None

    @field_validator("name", "account_name_glob")
    @classmethod
    def _must_not_be_blank(cls, value: str | None) -> str | None:
        if value is None:
            raise ValueError("value must not be null")
        if not value.strip():
            raise ValueError("value must not be blank")
        return value

    @field_validator("active")
    @classmethod
    def _active_must_not_be_null(cls, value: bool | None) -> bool:
        if value is None:
            raise ValueError("active must not be null")
        return value

    @field_validator("expires_at")
    @classmethod
    def _aware_expiry(cls, value: datetime | None) -> datetime | None:
        return _timezone_aware(value)


class ExpectedAccountRuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None = None
    scope: str
    target: dict[str, Any]
    account_name_glob: str
    match_principal_types: list[PrincipalType] | None = None
    approved_by: str
    approved_at: datetime
    expires_at: datetime | None = None
    active: bool
