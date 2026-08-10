"""Append-only account lifecycle events and expected-account suppression rules."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import ENUM as PgEnum
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.db_types import JSONB, UUID
from app.models._base import created_at, updated_at, uuid_pk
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


class AccountLifecycleEvent(Base):
    """Detected lifecycle transition; updated only to record a disposition."""

    __tablename__ = "account_lifecycle_events"
    __table_args__ = (
        UniqueConstraint(
            "account_id", "event_type", "detected_at", name="uq_lifecycle_event_idempotent"
        ),
        UniqueConstraint(
            "job_target_id",
            "account_id",
            "event_type",
            name="uq_lifecycle_event_scan_event",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    account_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("accounts_normalized.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True, index=True
    )
    account_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    previous_account_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    auth_source: Mapped[AuthSource] = mapped_column(
        PgEnum(AuthSource, name="auth_source_enum", create_type=False), nullable=False
    )
    platform: Mapped[Platform] = mapped_column(
        PgEnum(Platform, name="platform_enum", create_type=False), nullable=False, index=True
    )
    native_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_type: Mapped[LifecycleEventType] = mapped_column(
        PgEnum(LifecycleEventType, name="lifecycle_event_type_enum", create_type=False),
        nullable=False,
        index=True,
    )
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    job_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("discovery_jobs.id", ondelete="SET NULL"), nullable=True
    )
    job_target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("discovery_job_targets.id", ondelete="SET NULL"),
        nullable=True,
    )
    privilege_classification_at_event: Mapped[PrivilegeClass] = mapped_column(
        PgEnum(PrivilegeClass, name="privilege_class_enum", create_type=False), nullable=False
    )
    is_privileged_at_event: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    principal_type_at_event: Mapped[PrincipalType] = mapped_column(
        PgEnum(PrincipalType, name="principal_type_enum", create_type=False), nullable=False
    )
    enabled_status_at_event: Mapped[EnabledStatus] = mapped_column(
        PgEnum(EnabledStatus, name="enabled_status_enum", create_type=False), nullable=False
    )
    asset_criticality_at_event: Mapped[str | None] = mapped_column(String(16), nullable=True)
    asset_environment_at_event: Mapped[str | None] = mapped_column(String(32), nullable=True)
    risk_at_event: Mapped[EventRisk] = mapped_column(
        PgEnum(EventRisk, name="event_risk_enum", create_type=False), nullable=False, index=True
    )
    collection_mode: Mapped[str | None] = mapped_column(String(32), nullable=True)
    disposition: Mapped[EventDisposition] = mapped_column(
        PgEnum(EventDisposition, name="event_disposition_enum", create_type=False),
        nullable=False,
        default=EventDisposition.pending,
        index=True,
    )
    disposition_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    disposition_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    disposition_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    ticket_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    suppressed_by_rule_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("expected_account_rules.id", ondelete="SET NULL"),
        nullable=True,
    )

    created_at: Mapped[datetime] = created_at()


class ExpectedAccountRule(Base):
    """Approved suppression rule; matching events remain recorded."""

    __tablename__ = "expected_account_rules"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    account_name_glob: Mapped[str] = mapped_column(String(255), nullable=False)
    match_principal_types: Mapped[list | None] = mapped_column(JSONB, nullable=True)
    approved_by: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)

    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = updated_at()
