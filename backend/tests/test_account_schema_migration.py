"""PostgreSQL coverage for Account ORM and Alembic schema parity."""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
from sqlalchemy import Boolean, SmallInteger, String, create_engine, inspect, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import make_url
from sqlalchemy.orm import sessionmaker

import app.models  # noqa: F401
from app.models.account import Account
from app.models.asset import Asset
from app.models.enums import (
    ActivityStatus,
    AuthSource,
    EnabledStatus,
    InteractiveStatus,
    Platform,
    PrincipalType,
    PrivilegeClass,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]
DATABASE_URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE_NAME = "lifecycle_backfill_test"
INTERACTIVE_COLUMNS = {
    "interactive_confidence": (SmallInteger, None),
    "interactive_detection_method": (String, 128),
    "interactive_evidence_summary": (JSONB, None),
    "interactive_last_observed_logon_type": (String, 32),
    "allows_local_logon": (Boolean, None),
    "allows_remote_interactive_logon": (Boolean, None),
    "allows_service_logon": (Boolean, None),
    "allows_batch_logon": (Boolean, None),
    "allows_network_logon": (Boolean, None),
    "review_required_reason": (String, 512),
    "principal_source": (String, 32),
}
INTERACTIVE_STATUS_LABELS = (
    "interactive",
    "non_interactive",
    "unknown",
    "interactive_capable",
    "non_interactive_only",
    "service_or_batch_only",
    "network_only",
    "unknown_review_required",
)


def _run_alembic(database_url: str, *args: str) -> None:
    subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        env=os.environ | {"APP_ENV": "test", "DATABASE_URL": database_url},
        check=True,
        capture_output=True,
        text=True,
    )


def _reset_database(database_url: str) -> None:
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))
    finally:
        engine.dispose()


def _account_columns(database_url: str) -> dict[str, dict]:
    engine = create_engine(database_url)
    try:
        return {
            column["name"]: column
            for column in inspect(engine).get_columns("accounts_normalized")
        }
    finally:
        engine.dispose()


def _interactive_status_labels(database_url: str) -> tuple[str, ...]:
    engine = create_engine(database_url)
    try:
        enums = inspect(engine).get_enums()
        enum = next(item for item in enums if item["name"] == "interactive_status_enum")
        return tuple(enum["labels"])
    finally:
        engine.dispose()


@pytest.fixture
def disposable_postgres_url() -> str:
    database_url = os.environ.get(DATABASE_URL_ENV)
    if not database_url:
        pytest.skip(f"set {DATABASE_URL_ENV} to run PostgreSQL migration coverage")

    parsed = make_url(database_url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE_NAME:
        pytest.fail(
            f"{DATABASE_URL_ENV} must target disposable PostgreSQL database "
            f"{EXPECTED_DATABASE_NAME!r}"
        )
    return database_url


@pytest.mark.integration
def test_account_interactive_schema_matches_orm_and_downgrade_reupgrade_is_safe(
    disposable_postgres_url: str,
):
    """Every mapped field/status must survive the supported migration lifecycle."""
    database_url = disposable_postgres_url
    _reset_database(database_url)
    try:
        _run_alembic(database_url, "upgrade", "0013")
        assert INTERACTIVE_COLUMNS.keys().isdisjoint(_account_columns(database_url))

        _run_alembic(database_url, "upgrade", "head")
        columns = _account_columns(database_url)
        for name, (expected_type, expected_length) in INTERACTIVE_COLUMNS.items():
            column = columns[name]
            assert column["nullable"] is True
            assert isinstance(column["type"], expected_type)
            if expected_length is not None:
                assert column["type"].length == expected_length

        engine = create_engine(database_url)
        Session = sessionmaker(bind=engine, expire_on_commit=False)
        session = Session()
        account_ids: dict[str, uuid.UUID] = {}
        try:
            asset = Asset(hostname=f"interactive-schema-{uuid.uuid4()}", platform=Platform.windows)
            assert tuple(status.value for status in InteractiveStatus) == INTERACTIVE_STATUS_LABELS
            for label in INTERACTIVE_STATUS_LABELS:
                account_id = uuid.uuid4()
                account_ids[label] = account_id
                account = Account(
                    id=account_id,
                    asset=asset,
                    platform=Platform.windows,
                    source_type="windows_local",
                    account_name=f"schema-roundtrip-{label}",
                    principal_type=PrincipalType.human,
                    auth_source=AuthSource.local,
                    enabled_status=EnabledStatus.enabled,
                    interactive_status=InteractiveStatus(label),
                    privilege_classification=PrivilegeClass.non_privileged,
                    privilege_confidence=87,
                    risk_score=12,
                    is_shared=False,
                    password_never_expires=False,
                    activity_status=ActivityStatus.active,
                    interactive_confidence=93 if label == "interactive" else None,
                    interactive_detection_method=(
                        "user-rights-and-events" if label == "interactive" else None
                    ),
                    interactive_evidence_summary=(
                        {"logon_types": [2, 10]} if label == "interactive" else None
                    ),
                    interactive_last_observed_logon_type=(
                        "10" if label == "interactive" else None
                    ),
                    allows_local_logon=True if label == "interactive" else None,
                    allows_remote_interactive_logon=True if label == "interactive" else None,
                    allows_service_logon=False if label == "interactive" else None,
                    allows_batch_logon=False if label == "interactive" else None,
                    allows_network_logon=True if label == "interactive" else None,
                    review_required_reason=(
                        "confirm delegated access" if label == "interactive" else None
                    ),
                    principal_source="ActiveDirectory" if label == "interactive" else None,
                    discovered_at=datetime.now(UTC),
                )
                session.add(account)
            session.commit()
            session.expire_all()

            assert {
                label: session.get(Account, account_id).interactive_status.value
                for label, account_id in account_ids.items()
            } == {label: label for label in INTERACTIVE_STATUS_LABELS}
            loaded = session.get(Account, account_ids["interactive"])
            assert loaded is not None
            assert {
                name: getattr(loaded, name) for name in INTERACTIVE_COLUMNS
            } == {
                "interactive_confidence": 93,
                "interactive_detection_method": "user-rights-and-events",
                "interactive_evidence_summary": {"logon_types": [2, 10]},
                "interactive_last_observed_logon_type": "10",
                "allows_local_logon": True,
                "allows_remote_interactive_logon": True,
                "allows_service_logon": False,
                "allows_batch_logon": False,
                "allows_network_logon": True,
                "review_required_reason": "confirm delegated access",
                "principal_source": "ActiveDirectory",
            }
            assert _interactive_status_labels(database_url) == INTERACTIVE_STATUS_LABELS
        finally:
            session.close()
            engine.dispose()

        _run_alembic(database_url, "downgrade", "0013")
        assert INTERACTIVE_COLUMNS.keys().isdisjoint(_account_columns(database_url))
        # PostgreSQL cannot safely remove enum values; downgrade intentionally
        # preserves them so existing rows remain readable.
        assert _interactive_status_labels(database_url) == INTERACTIVE_STATUS_LABELS

        _run_alembic(database_url, "upgrade", "head")
        assert _interactive_status_labels(database_url) == INTERACTIVE_STATUS_LABELS
        engine = create_engine(database_url)
        Session = sessionmaker(bind=engine)
        session = Session()
        try:
            loaded = session.get(Account, account_ids["interactive"])
            assert loaded is not None
            assert all(getattr(loaded, name) is None for name in INTERACTIVE_COLUMNS)
            assert {
                label: session.get(Account, account_id).interactive_status.value
                for label, account_id in account_ids.items()
            } == {label: label for label in INTERACTIVE_STATUS_LABELS}
        finally:
            session.close()
            engine.dispose()
    finally:
        _reset_database(database_url)
