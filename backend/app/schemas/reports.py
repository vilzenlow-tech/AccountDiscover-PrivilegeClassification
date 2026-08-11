"""Validated public schemas for scheduled reports and frozen runs."""

from __future__ import annotations

import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictStr,
    StringConstraints,
    field_validator,
    model_validator,
)

from app.models.enums import LifecycleEventType, ReportType
from app.services.report_delivery import _normalize_recipients
from app.services.reports import _validated_parameters
from app.services.scheduler import next_run_for

_PUBLIC_PARAMETER_KEYS = frozenset(
    {"event_types", "only_privileged", "scope", "min_risk", "window_days"}
)
_WINDOW_DAYS_ERROR = "parameters.window_days must be an integer between 0 and 365"
_MAX_EVENT_TYPES = len(LifecycleEventType)
_MAX_RECIPIENTS = 50


def _safe_text(value: str) -> str:
    if any(unicodedata.category(character) in {"Cc", "Cf"} for character in value):
        raise ValueError("text must not contain control characters")
    return value


def _valid_cron(value: str) -> str:
    try:
        next_run = next_run_for(value)
    except Exception as exc:
        raise ValueError("invalid GMT+8 cron expression") from exc
    if next_run is None:
        raise ValueError("cron expression has no future GMT+8 fire time")
    return value


def _parameter_cardinality(value: Any) -> Any:
    if type(value) is dict:
        event_types = value.get("event_types")
        if type(event_types) is list and len(event_types) > _MAX_EVENT_TYPES:
            raise ValueError(
                f"parameters.event_types must contain at most {_MAX_EVENT_TYPES} items"
            )
    return value


def _public_parameters(value: dict[str, Any]) -> dict[str, Any]:
    unknown = sorted(set(value) - _PUBLIC_PARAMETER_KEYS)
    if unknown:
        raise ValueError(f"unsupported report parameters: {', '.join(unknown)}")
    _validated_parameters(value)
    if "window_days" in value:
        window_days = value["window_days"]
        if type(window_days) is not int or not 0 <= window_days <= 365:
            raise ValueError(_WINDOW_DAYS_ERROR)
    normalized = dict(value)
    event_types = normalized.get("event_types")
    if type(event_types) is list:
        normalized["event_types"] = list(dict.fromkeys(event_types))
    return normalized


def _recipient_cardinality(value: Any) -> Any:
    if type(value) is not list:
        raise ValueError("email_recipients must be a list")
    if len(value) > _MAX_RECIPIENTS:
        raise ValueError(
            f"email_recipients must contain at most {_MAX_RECIPIENTS} items"
        )
    if not all(type(recipient) is str for recipient in value):
        raise ValueError("email_recipients must contain only strings")
    return value


def _recipients(value: list[str]) -> list[str]:
    return _normalize_recipients(value)


Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=128),
    AfterValidator(_safe_text),
]
Description = Annotated[
    str,
    StringConstraints(strip_whitespace=True, max_length=512),
    AfterValidator(_safe_text),
]
Cron = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=64),
    AfterValidator(_valid_cron),
]
Parameters = Annotated[
    dict[str, Any],
    BeforeValidator(_parameter_cardinality),
    AfterValidator(_public_parameters),
]
Recipients = Annotated[
    list[StrictStr],
    BeforeValidator(_recipient_cardinality),
    AfterValidator(_recipients),
]
ReportFormat = Literal["csv", "xlsx"]
RunStatus = Literal["pending", "running", "success", "failed"]
DeliveryStatus = Literal[
    "not_requested", "pending", "queued", "sending", "sent", "failed"
]


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


class ReportScheduleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Name
    description: Description | None = None
    report_type: ReportType = ReportType.account_lifecycle
    cron: Cron
    parameters: Parameters = Field(default_factory=dict)
    format: ReportFormat = "csv"
    email_recipients: Recipients | None = None


class ReportScheduleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: Description | None = None
    cron: Cron | None = None
    parameters: Parameters | None = None
    format: ReportFormat | None = None
    enabled: StrictBool | None = None
    email_recipients: Recipients | None = None

    @model_validator(mode="after")
    def _nonnullable_updates(self):
        for field_name in ("cron", "parameters", "format", "enabled"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"{field_name} cannot be null")
        return self


class ReportScheduleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    description: str | None = None
    report_type: ReportType
    cron: str
    parameters: dict
    format: ReportFormat
    enabled: bool
    email_recipients: list[str] | None = None
    last_run_at: datetime | None = None
    last_success_at: datetime | None = None
    next_run_at: datetime | None = None
    created_by: str | None = None

    _utc_timestamps = field_validator(
        "last_run_at",
        "last_success_at",
        "next_run_at",
        mode="before",
    )(_as_utc)


class ReportRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    schedule_id: uuid.UUID | None = None
    report_type: ReportType
    window_start: datetime
    window_end: datetime
    status: RunStatus
    started_at: datetime | None = None
    finished_at: datetime | None = None
    row_count: int | None = None
    coverage_snapshot: dict | None = None
    artifact_filename: str | None = None
    error_detail: str | None = None
    delivery_status: DeliveryStatus
    delivery_started_at: datetime | None = None
    delivery_error: str | None = None

    _utc_timestamps = field_validator(
        "window_start",
        "window_end",
        "started_at",
        "finished_at",
        "delivery_started_at",
        mode="before",
    )(_as_utc)


class ReportNotificationOut(BaseModel):
    id: uuid.UUID
    title: str
    body: str | None = None
    created_at: datetime
    report_run_id: uuid.UUID | None = None
    filename: str | None = None

    _utc_created_at = field_validator("created_at", mode="before")(_as_utc)
