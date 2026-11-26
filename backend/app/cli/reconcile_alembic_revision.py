"""Re-stamp databases migrated on the pre-merge lifecycle branch.

Both pre-merge lines used Alembic ids 0014-0016 for different migrations. The
merge kept this line's 0014-0017 (passkeys onward) and renumbered the lifecycle
branch's 0013a and 0014-0016 to 0018-0021. A database upgraded on the old
lifecycle branch therefore carries an id that now names a different migration
(or, for 0013a, no migration at all).

Such a database is moved back to 0013, the last revision both lines share.
``alembic upgrade head`` then applies 0014-0017 for the first time, and
0018-0021 skip every object the lifecycle branch already created; 0020 skips
its backfill when account_lifecycle_events already holds any event. No rows
are touched here:
only ``alembic_version`` changes.

Run before every upgrade (``make migrate``):

    python -m app.cli.reconcile_alembic_revision && alembic upgrade head
"""
from __future__ import annotations

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Connection
from sqlalchemy.pool import NullPool

SHARED_ANCESTOR = "0013"
LIFECYCLE_ONLY_REVISION = "0013a"
# Ids the lifecycle branch used for account_lifecycle, lifecycle_backfill and
# scheduled_reporting; on this line they are passkeys through agent provenance.
COLLIDING_REVISIONS = frozenset({"0014", "0015", "0016"})


def reconcile_revision(connection: Connection) -> str | None:
    """Return the revision stamped, or ``None`` when nothing changed.

    Rules, in order:

    * version ``0013a`` -> stamp ``0013``;
    * version in ``{0014, 0015, 0016}`` with table ``account_lifecycle_events``
      present and table ``passkeys`` absent -> stamp ``0013``;
    * otherwise change nothing.
    """
    inspector = inspect(connection)
    if not inspector.has_table("alembic_version"):
        return None
    versions = connection.execute(text("SELECT version_num FROM alembic_version")).scalars().all()
    # Both pre-merge lines were linear; several heads is not a state they made.
    if len(versions) != 1:
        return None
    (version,) = versions

    if version == LIFECYCLE_ONLY_REVISION:
        return _stamp(connection, version, SHARED_ANCESTOR)
    if (
        version in COLLIDING_REVISIONS
        and inspector.has_table("account_lifecycle_events")
        and not inspector.has_table("passkeys")
    ):
        return _stamp(connection, version, SHARED_ANCESTOR)
    return None


def _stamp(connection: Connection, current: str, target: str) -> str:
    connection.execute(
        text("UPDATE alembic_version SET version_num = :target WHERE version_num = :current"),
        {"target": target, "current": current},
    )
    return target


def main() -> int:
    from app.config import get_settings

    engine = create_engine(get_settings().database_url, poolclass=NullPool)
    try:
        with engine.begin() as connection:
            before = None
            if inspect(connection).has_table("alembic_version"):
                before = connection.execute(
                    text("SELECT version_num FROM alembic_version")
                ).scalars().all()
            stamped = reconcile_revision(connection)
    finally:
        engine.dispose()

    if stamped is None:
        print(f"alembic_version unchanged ({', '.join(before) if before else 'not stamped'})")
    else:
        print(
            f"alembic_version {before[0]} -> {stamped}: database was migrated on the "
            "pre-merge lifecycle branch; upgrade will apply 0014-0017 and skip objects "
            "that already exist"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
