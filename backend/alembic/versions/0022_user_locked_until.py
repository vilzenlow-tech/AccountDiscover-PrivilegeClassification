"""Timed sign-in lock for users, replacing deactivation after repeated failures.

Revision ID: 0022
Revises: 0021
Create Date: 2026-11-25
"""
import sqlalchemy as sa

from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        # Rebuilding a referenced table with FK enforcement can clear dependants
        # via ON DELETE. Refuse before any destructive DDL (see 0017).
        if connection.exec_driver_sql("PRAGMA foreign_keys").scalar():
            raise RuntimeError("Disable SQLite foreign_keys before starting this migration transaction")
        with op.batch_alter_table("users") as batch:
            batch.drop_column("locked_until")
    else:
        op.drop_column("users", "locked_until")
