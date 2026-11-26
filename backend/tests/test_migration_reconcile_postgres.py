"""PostgreSQL coverage: databases migrated on either pre-merge branch reach head.

Both pre-merge lines used Alembic ids 0014-0016 for different migrations. The
merge kept this line's 0014-0017 and renumbered the lifecycle line's 0013a and
0014-0016 to 0018-0021. Each starting state here is built from the migration
files exactly as they existed on its branch, read from git history, so the
database carries the revision ids that branch actually stamped.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import make_url

BACKEND_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_DIR.parent
URL_ENV = "LIFECYCLE_BACKFILL_TEST_DATABASE_URL"
EXPECTED_DATABASE = "lifecycle_backfill_test"
SCRATCH_DATABASE = f"{EXPECTED_DATABASE}_reconcile"

# Branch tips whose migration files build the starting states.
PUBLISH_BEFORE_MERGE = "e801ca2"  # this line before the merge: 0014-0017
LIFECYCLE_BRANCH_TIP = "5834c1a"  # codex/account-lifecycle-tracking: 0013a, 0014-0016

BACKFILL_ID_PATTERN = "d0150015-____-5___-8___-____________"
T0 = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def pg_url():
    """A freshly created scratch database on the opted-in disposable server."""
    base_url = os.environ.get(URL_ENV)
    if not base_url:
        pytest.skip(f"set {URL_ENV} to run PostgreSQL migration reconcile coverage")
    parsed = make_url(base_url)
    if parsed.get_backend_name() != "postgresql" or parsed.database != EXPECTED_DATABASE:
        pytest.fail(f"{URL_ENV} must target disposable database {EXPECTED_DATABASE!r}")

    admin = create_engine(base_url, isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as connection:
            connection.execute(text(f"DROP DATABASE IF EXISTS {SCRATCH_DATABASE} WITH (FORCE)"))
            connection.execute(text(f"CREATE DATABASE {SCRATCH_DATABASE}"))
        yield parsed.set(database=SCRATCH_DATABASE).render_as_string(hide_password=False)
    finally:
        with admin.connect() as connection:
            connection.execute(text(f"DROP DATABASE IF EXISTS {SCRATCH_DATABASE} WITH (FORCE)"))
        admin.dispose()


def _run(args: list[str], database_url: str, cwd: Path = BACKEND_DIR) -> None:
    env = os.environ | {"APP_ENV": "test", "DATABASE_URL": database_url}
    result = subprocess.run(args, cwd=cwd, env=env, text=True, capture_output=True)
    if result.returncode != 0:
        raise AssertionError(
            f"{' '.join(args)} exited {result.returncode}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=REPO_ROOT, text=True, capture_output=True, check=True
    ).stdout


def _materialise_alembic(rev: str, destination: Path) -> Path:
    """Write ``backend/alembic`` as it was at ``rev`` and return an ini that uses it."""
    for path in _git("ls-tree", "-r", "--name-only", rev, "--", "backend/alembic").splitlines():
        target = destination / Path(path).relative_to("backend")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(_git("show", f"{rev}:{path}"))
    ini = _git("show", f"{rev}:backend/alembic.ini")
    if "\nscript_location = alembic\n" not in ini:
        raise AssertionError(f"unexpected alembic.ini layout at {rev}")
    ini_path = destination / "alembic.ini"
    ini_path.write_text(
        ini.replace(
            "\nscript_location = alembic\n",
            f"\nscript_location = {destination / 'alembic'}\n",
        )
    )
    return ini_path


def _upgrade_old(database_url: str, ini_path: Path, revision: str) -> None:
    # cwd stays backend/ so prepend_sys_path = . makes ``app`` importable for env.py.
    _run([sys.executable, "-m", "alembic", "-c", str(ini_path), "upgrade", revision], database_url)


def _seed_accounts(database_url: str, count: int) -> None:
    """Accounts across five assets: about two thirds from each asset's first scan."""
    asset_ids = [uuid.uuid4() for _ in range(5)]
    assets = [
        {
            "id": asset_id,
            "hostname": f"estate-host-{index}",
            "ip_address": f"10.0.0.{index + 1}",
            "criticality": "high" if index % 2 else "low",
            "environment": "production" if index % 2 else "dev",
        }
        for index, asset_id in enumerate(asset_ids)
    ]
    accounts = [
        {
            "id": uuid.uuid4(),
            "asset_id": asset_ids[index % len(asset_ids)],
            "account_name": f"estate_account_{index}",
            "privilege_classification": "full_admin" if index % 7 == 0 else "non_privileged",
            "discovered_at": T0 if index % 3 else T0 + timedelta(days=1),
        }
        for index in range(count)
    ]
    _insert_accounts(database_url, assets, accounts)


def _insert_accounts(database_url: str, assets: list[dict], accounts: list[dict]) -> None:
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            if assets:
                connection.execute(
                    text(
                        "INSERT INTO assets (id, hostname, ip_address, platform, criticality, "
                        "environment) VALUES (:id, :hostname, :ip_address, 'windows', "
                        ":criticality, :environment)"
                    ),
                    assets,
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
                accounts,
            )
    finally:
        engine.dispose()


def _add_account_from_later_incomplete_scan(database_url: str) -> None:
    """A scan after the backfill stored an account but, being incomplete, no event.

    Re-running the backfill would fabricate an unreviewed creation for it.
    """
    engine = create_engine(database_url)
    try:
        with engine.connect() as connection:
            asset_id = connection.execute(
                text("SELECT id FROM assets ORDER BY hostname LIMIT 1")
            ).scalar_one()
    finally:
        engine.dispose()
    _insert_accounts(
        database_url,
        [],
        [
            {
                "id": uuid.uuid4(),
                "asset_id": asset_id,
                "account_name": "later_incomplete_scan_account",
                "privilege_classification": "full_admin",
                "discovered_at": T0 + timedelta(days=30),
            }
        ],
    )


def _record_live_events(database_url: str) -> None:
    """What the lifecycle branch's live recorder wrote after its scans.

    Each scan's events carry the recorder's own timestamp, taken after the
    accounts were stored, and uuid4 ids that never match the backfill pattern.
    """
    engine = create_engine(database_url)
    try:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "INSERT INTO account_lifecycle_events ("
                    "id, account_id, asset_id, asset_id_at_event, asset_hostname_at_event, "
                    "asset_ip_address_at_event, account_name, auth_source, platform, event_type, "
                    "detected_at, privilege_classification_at_event, is_privileged_at_event, "
                    "principal_type_at_event, enabled_status_at_event, risk_at_event, disposition"
                    ") SELECT "
                    "gen_random_uuid(), a.id, a.asset_id, a.asset_id, ast.hostname, "
                    "ast.ip_address, a.account_name, a.auth_source, a.platform, "
                    "CASE WHEN a.discovered_at = f.first_seen "
                    "THEN 'baseline'::lifecycle_event_type_enum "
                    "ELSE 'created'::lifecycle_event_type_enum END, "
                    "a.discovered_at + interval '2 seconds', a.privilege_classification, "
                    "a.privilege_classification::text = 'full_admin', a.principal_type, "
                    "a.enabled_status, "
                    "CASE WHEN a.privilege_classification::text = 'full_admin' "
                    "THEN 'high'::event_risk_enum ELSE 'low'::event_risk_enum END, "
                    "CASE WHEN a.discovered_at = f.first_seen "
                    "THEN 'not_applicable'::event_disposition_enum "
                    "ELSE 'pending'::event_disposition_enum END "
                    "FROM accounts_normalized a "
                    "JOIN (SELECT asset_id, MIN(discovered_at) AS first_seen "
                    "FROM accounts_normalized GROUP BY asset_id) f ON f.asset_id = a.asset_id "
                    "JOIN assets ast ON ast.id = a.asset_id"
                )
            )
    finally:
        engine.dispose()


def build_database(pg_url: str, start: str, seed_backfill_events: int = 0) -> None:
    """Bring the scratch database to ``start`` using that branch's own migrations."""
    if start == "fresh":
        if seed_backfill_events:
            raise ValueError("a fresh database has no lifecycle history to seed")
        return
    rev, target = {
        "publish_0017": (PUBLISH_BEFORE_MERGE, "0017"),
        "lifecycle_0016": (LIFECYCLE_BRANCH_TIP, "0016"),
        "lifecycle_0013a": (LIFECYCLE_BRANCH_TIP, "0013a"),
    }[start]
    if seed_backfill_events and start != "lifecycle_0016":
        raise ValueError("backfill events exist only once lifecycle 0015 has run")
    with tempfile.TemporaryDirectory(prefix=f"alembic-{rev}-") as tmp:
        ini_path = _materialise_alembic(rev, Path(tmp))
        if seed_backfill_events:
            # Accounts must exist before the lifecycle branch's own backfill (old 0015).
            _upgrade_old(pg_url, ini_path, "0014")
            _seed_accounts(pg_url, seed_backfill_events)
        _upgrade_old(pg_url, ini_path, target)
    assert current_revision(pg_url) == target
    if seed_backfill_events:
        assert len(backfill_event_ids(pg_url)) == seed_backfill_events
        _add_account_from_later_incomplete_scan(pg_url)


def reconcile_and_upgrade(pg_url: str) -> None:
    """The ``make migrate`` sequence: reconcile the stamp, then upgrade to head."""
    _run([sys.executable, "-m", "app.cli.reconcile_alembic_revision"], pg_url)
    _run([sys.executable, "-m", "alembic", "upgrade", "head"], pg_url)


def current_revision(pg_url: str) -> str:
    engine = create_engine(pg_url)
    try:
        with engine.connect() as connection:
            return connection.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
    finally:
        engine.dispose()


def tables(pg_url: str) -> set[str]:
    engine = create_engine(pg_url)
    try:
        return set(inspect(engine).get_table_names())
    finally:
        engine.dispose()


def count(pg_url: str, table: str) -> int:
    engine = create_engine(pg_url)
    try:
        with engine.connect() as connection:
            return connection.execute(text(f"SELECT count(*) FROM {table}")).scalar_one()
    finally:
        engine.dispose()


def backfill_event_ids(pg_url: str) -> set[str]:
    engine = create_engine(pg_url)
    try:
        with engine.connect() as connection:
            rows = connection.execute(
                text("SELECT id::text FROM account_lifecycle_events WHERE id::text LIKE :pattern"),
                {"pattern": BACKFILL_ID_PATTERN},
            )
            return {row[0] for row in rows}
    finally:
        engine.dispose()


def lifecycle_events(pg_url: str) -> list[tuple]:
    engine = create_engine(pg_url)
    try:
        with engine.connect() as connection:
            return [
                tuple(row)
                for row in connection.execute(
                    text(
                        "SELECT id::text, account_id::text, event_type::text, detected_at, "
                        "risk_at_event::text, disposition::text "
                        "FROM account_lifecycle_events ORDER BY id"
                    )
                )
            ]
    finally:
        engine.dispose()


@pytest.mark.integration
@pytest.mark.parametrize("start", ["fresh", "publish_0017", "lifecycle_0016", "lifecycle_0013a"])
def test_any_starting_database_reaches_head(pg_url, start):
    build_database(pg_url, start)
    reconcile_and_upgrade(pg_url)
    assert current_revision(pg_url) == "0022"
    assert {
        "passkeys",
        "authentication_activities",
        "account_lifecycle_events",
        "report_schedules",
    } <= tables(pg_url)


@pytest.mark.integration
def test_lifecycle_backfill_rows_survive(pg_url):
    build_database(pg_url, "lifecycle_0016", seed_backfill_events=355)
    seeded_ids = backfill_event_ids(pg_url)
    reconcile_and_upgrade(pg_url)
    assert count(pg_url, "account_lifecycle_events") == 355
    assert backfill_event_ids(pg_url) == seeded_ids


@pytest.mark.integration
def test_live_lifecycle_history_without_backfill_rows_gets_no_backfill(pg_url):
    """Old 0015 ran before any account existed; the live recorder wrote the history."""
    build_database(pg_url, "lifecycle_0016")
    _seed_accounts(pg_url, 12)
    _record_live_events(pg_url)
    live_events = lifecycle_events(pg_url)
    assert len(live_events) == 12
    assert backfill_event_ids(pg_url) == set()

    reconcile_and_upgrade(pg_url)

    assert current_revision(pg_url) == "0022"
    assert backfill_event_ids(pg_url) == set()
    assert lifecycle_events(pg_url) == live_events
