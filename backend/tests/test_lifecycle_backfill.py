"""PostgreSQL integration coverage for lifecycle migration 0020."""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

BACKEND_DIR = Path(__file__).resolve().parents[1]
TEST_DATABASE_URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
TEST_DATABASE_NAME = "lifecycle_backfill_test"
T0 = datetime(2026, 1, 1, tzinfo=UTC)


def _run_alembic(database_url: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run the project's Alembic command against the dedicated test database."""
    env = os.environ | {"APP_ENV": "test", "DATABASE_URL": database_url}
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=BACKEND_DIR,
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )


@pytest.fixture
def lifecycle_backfill_database_url() -> str:
    """Provide an explicitly opted-in, disposable PostgreSQL database only."""
    database_url = os.environ.get(TEST_DATABASE_URL_ENV)
    if not database_url:
        pytest.skip(f"set {TEST_DATABASE_URL_ENV} to run PostgreSQL migration coverage")

    url = make_url(database_url)
    if url.get_backend_name() != "postgresql" or url.database != TEST_DATABASE_NAME:
        pytest.fail(
            f"{TEST_DATABASE_URL_ENV} must target PostgreSQL database {TEST_DATABASE_NAME!r}"
        )
    return database_url


def _reset_database(database_url: str) -> None:
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(text("DROP SCHEMA public CASCADE"))
            connection.execute(text("CREATE SCHEMA public"))
    finally:
        engine.dispose()


def _seed_accounts(database_url: str) -> None:
    primary_asset_id = uuid.uuid4()
    later_asset_id = uuid.uuid4()
    rows = [
        {
            "id": uuid.uuid4(),
            "asset_id": primary_asset_id,
            "account_name": "first_regular",
            "privilege_classification": "non_privileged",
            "discovered_at": T0,
        },
        {
            "id": uuid.uuid4(),
            "asset_id": primary_asset_id,
            "account_name": "first_privileged",
            "privilege_classification": "full_admin",
            "discovered_at": T0,
        },
        {
            "id": uuid.uuid4(),
            "asset_id": primary_asset_id,
            "account_name": "later_one_second",
            "privilege_classification": "non_privileged",
            "discovered_at": T0 + timedelta(seconds=1),
        },
        {
            "id": uuid.uuid4(),
            "asset_id": later_asset_id,
            "account_name": "separate_asset_first",
            "privilege_classification": "non_privileged",
            "discovered_at": T0 + timedelta(seconds=1),
        },
    ]
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO assets (id, hostname, ip_address, platform, criticality, environment) "
                    "VALUES (:id, :hostname, :ip_address, 'windows', :criticality, :environment)"
                ),
                [
                    {
                        "id": primary_asset_id,
                        "hostname": "primary-asset",
                        "ip_address": "10.20.30.40",
                        "criticality": "CRITICAL",
                        "environment": "PRODUCTION",
                    },
                    {
                        "id": later_asset_id,
                        "hostname": "later-asset",
                        "ip_address": None,
                        "criticality": "low",
                        "environment": "dev",
                    },
                ],
            )
            connection.execute(
                text(
                    "INSERT INTO accounts_normalized ("
                    "id, asset_id, platform, source_type, account_name, auth_source, "
                    "principal_type, enabled_status, privilege_classification, discovered_at"
                    ") VALUES ("
                    ":id, :asset_id, 'windows', 'windows_local', :account_name, 'local', "
                    "'human', 'enabled', :privilege_classification, :discovered_at)"
                ),
                rows,
            )
    finally:
        engine.dispose()


def _events_by_name(database_url: str) -> dict[str, dict]:
    engine = create_engine(database_url)
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT account_name, event_type::text, detected_at, asset_id::text, "
                    "id::text AS id, "
                    "privilege_classification_at_event::text, is_privileged_at_event, "
                    "asset_criticality_at_event, asset_environment_at_event, "
                    "asset_id_at_event::text, asset_hostname_at_event, asset_ip_address_at_event, "
                    "risk_at_event::text, collection_mode, disposition::text "
                    "FROM account_lifecycle_events"
                )
            ).mappings()
            return {row["account_name"]: dict(row) for row in rows}
    finally:
        engine.dispose()


def _event_counts(database_url: str) -> tuple[int, int, list[dict]]:
    engine = create_engine(database_url)
    try:
        with engine.connect() as connection:
            total = connection.execute(
                text("SELECT count(*) FROM account_lifecycle_events")
            ).scalar_one()
            distinct_ids = connection.execute(
                text("SELECT count(DISTINCT id) FROM account_lifecycle_events")
            ).scalar_one()
            groups = connection.execute(
                text(
                    "SELECT account_name, event_type::text, detected_at, count(*) AS count "
                    "FROM account_lifecycle_events "
                    "GROUP BY account_name, event_type, detected_at "
                    "ORDER BY account_name, event_type, detected_at"
                )
            ).mappings()
            return total, distinct_ids, [dict(group) for group in groups]
    finally:
        engine.dispose()


def _insert_legitimate_not_applicable_event(database_url: str) -> None:
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            account = connection.execute(
                text(
                    "SELECT a.id, a.asset_id, ast.hostname, ast.ip_address "
                    "FROM accounts_normalized a JOIN assets ast ON ast.id = a.asset_id "
                    "WHERE account_name = 'first_regular'"
                )
            ).mappings().one()
            connection.execute(
                text(
                    "INSERT INTO account_lifecycle_events ("
                    "id, account_id, asset_id, asset_id_at_event, asset_hostname_at_event, "
                    "asset_ip_address_at_event, account_name, auth_source, platform, event_type, "
                    "detected_at, privilege_classification_at_event, is_privileged_at_event, "
                    "principal_type_at_event, enabled_status_at_event, risk_at_event, disposition"
                    ") VALUES ("
                    ":id, :account_id, :asset_id, :asset_id, :hostname, :ip_address, "
                    "'operator_baseline', 'local', 'windows', "
                    "'baseline', :detected_at, 'non_privileged', false, 'human', 'enabled', "
                    "'low', 'not_applicable')"
                ),
                {
                    "id": uuid.uuid4(),
                    "account_id": account["id"],
                    "asset_id": account["asset_id"],
                    "hostname": account["hostname"],
                    "ip_address": account["ip_address"],
                    "detected_at": T0 + timedelta(days=1),
                },
            )
    finally:
        engine.dispose()


@pytest.mark.integration
def test_0020_backfill_uses_exact_per_asset_first_seen_and_provenance_safe_downgrade(
    lifecycle_backfill_database_url: str,
):
    """A fuzzy/global minimum or incomplete snapshot would misstate historical events."""
    _reset_database(lifecycle_backfill_database_url)
    try:
        _run_alembic(lifecycle_backfill_database_url, "upgrade", "0019")
        _seed_accounts(lifecycle_backfill_database_url)

        _run_alembic(lifecycle_backfill_database_url, "upgrade", "0020")
        events = _events_by_name(lifecycle_backfill_database_url)

        assert {
            name: (event["event_type"], event["disposition"])
            for name, event in events.items()
        } == {
            "first_regular": ("baseline", "not_applicable"),
            "first_privileged": ("baseline", "not_applicable"),
            "later_one_second": ("created", "not_reviewed_backfill"),
            "separate_asset_first": ("baseline", "not_applicable"),
        }
        assert events["later_one_second"]["detected_at"] == T0 + timedelta(seconds=1)
        assert {key: events["first_privileged"][key] for key in (
            "account_name",
            "event_type",
            "detected_at",
            "privilege_classification_at_event",
            "is_privileged_at_event",
            "asset_criticality_at_event",
            "asset_environment_at_event",
            "risk_at_event",
            "collection_mode",
            "disposition",
        )} == {
            "account_name": "first_privileged",
            "event_type": "baseline",
            "detected_at": T0,
            "privilege_classification_at_event": "full_admin",
            "is_privileged_at_event": True,
            "asset_criticality_at_event": "CRITICAL",
            "asset_environment_at_event": "PRODUCTION",
            "risk_at_event": "critical",
            "collection_mode": None,
            "disposition": "not_applicable",
        }
        assert events["first_privileged"]["asset_hostname_at_event"] == "primary-asset"
        assert events["first_privileged"]["asset_ip_address_at_event"] == "10.20.30.40"
        assert events["first_regular"]["risk_at_event"] == "medium"
        assert all(event["id"].startswith("d0150015-") for event in events.values())
        assert all(event["id"][14] == "5" and event["id"][19] == "8" for event in events.values())

        engine = create_engine(lifecycle_backfill_database_url)
        try:
            with engine.begin() as connection:
                connection.execute(text("UPDATE alembic_version SET version_num = '0019'"))
        finally:
            engine.dispose()
        _run_alembic(lifecycle_backfill_database_url, "upgrade", "0020")
        total, distinct_ids, groups = _event_counts(lifecycle_backfill_database_url)
        assert (total, distinct_ids) == (4, 4)
        assert groups == [
            {
                "account_name": "first_privileged",
                "event_type": "baseline",
                "detected_at": T0,
                "count": 1,
            },
            {
                "account_name": "first_regular",
                "event_type": "baseline",
                "detected_at": T0,
                "count": 1,
            },
            {
                "account_name": "later_one_second",
                "event_type": "created",
                "detected_at": T0 + timedelta(seconds=1),
                "count": 1,
            },
            {
                "account_name": "separate_asset_first",
                "event_type": "baseline",
                "detected_at": T0 + timedelta(seconds=1),
                "count": 1,
            },
        ]

        engine = create_engine(lifecycle_backfill_database_url)
        try:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "UPDATE account_lifecycle_events "
                        "SET disposition = 'accepted_risk' "
                        "WHERE account_name = 'later_one_second'"
                    )
                )
        finally:
            engine.dispose()
        assert _events_by_name(lifecycle_backfill_database_url)["later_one_second"][
            "disposition"
        ] == "accepted_risk"

        _insert_legitimate_not_applicable_event(lifecycle_backfill_database_url)
        engine = create_engine(lifecycle_backfill_database_url)
        try:
            with engine.begin() as connection:
                connection.execute(
                    text("DELETE FROM assets WHERE hostname = 'primary-asset'")
                )
        finally:
            engine.dispose()
        deleted_asset_event = _events_by_name(lifecycle_backfill_database_url)[
            "first_privileged"
        ]
        assert deleted_asset_event["asset_id"] is None
        assert deleted_asset_event["asset_hostname_at_event"] == "primary-asset"
        assert deleted_asset_event["asset_ip_address_at_event"] == "10.20.30.40"
        _run_alembic(lifecycle_backfill_database_url, "downgrade", "0019")
        events = _events_by_name(lifecycle_backfill_database_url)
        assert set(events) == {"operator_baseline"}
        assert not events["operator_baseline"]["id"].startswith("d0150015-")
        assert {key: events["operator_baseline"][key] for key in (
            "account_name",
            "event_type",
            "detected_at",
            "privilege_classification_at_event",
            "is_privileged_at_event",
            "asset_criticality_at_event",
            "asset_environment_at_event",
            "risk_at_event",
            "collection_mode",
            "disposition",
        )} == {
                "account_name": "operator_baseline",
                "event_type": "baseline",
                "detected_at": T0 + timedelta(days=1),
                "privilege_classification_at_event": "non_privileged",
                "is_privileged_at_event": False,
                "asset_criticality_at_event": None,
                "asset_environment_at_event": None,
                "risk_at_event": "low",
                "collection_mode": None,
                "disposition": "not_applicable",
        }
    finally:
        _reset_database(lifecycle_backfill_database_url)
