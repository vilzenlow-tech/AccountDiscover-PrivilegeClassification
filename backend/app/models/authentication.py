"""Application authentication policy, passkeys, and single-use ceremonies."""
import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db import Base
from app.db_types import UUID
from app.models._base import created_at, uuid_pk


class AuthenticationPolicy(Base):
    __tablename__ = "authentication_policy"
    __table_args__ = (
        CheckConstraint("id = 1"),
        CheckConstraint("method IN ('password', 'passkey', 'either')"),
        CheckConstraint("activity_retention_days BETWEEN 1 AND 365"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    method: Mapped[str] = mapped_column(String(16), nullable=False, default="password")
    activity_retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)


class Passkey(Base):
    __tablename__ = "passkeys"
    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    created_at: Mapped[datetime] = created_at()
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuthenticationActivity(Base):
    __tablename__ = "authentication_activities"
    __table_args__ = (CheckConstraint("method IN ('password', 'passkey')"),)
    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), index=True)
    passkey_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("passkeys.id", ondelete="SET NULL"), nullable=True)
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    environment_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    browser: Mapped[str] = mapped_column(String(80), nullable=False)
    operating_system: Mapped[str] = mapped_column(String(80), nullable=False)
    new_environment: Mapped[bool] = mapped_column(nullable=False, default=False)
    occurred_at: Mapped[datetime] = created_at()


class AuthenticationChallenge(Base):
    __tablename__ = "authentication_challenges"
    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)
    challenge: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)


class AuthenticationRateLimit(Base):
    __tablename__ = "authentication_rate_limits"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
