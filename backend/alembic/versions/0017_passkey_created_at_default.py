"""Supply the timestamp default expected by passkey registration."""
import sqlalchemy as sa
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def _set_default(default):
    connection = op.get_bind()
    if connection.dialect.name == "sqlite":
        # Rebuilding a referenced table with FK enforcement can clear activity
        # references via ON DELETE SET NULL. Refuse before any destructive DDL.
        if connection.exec_driver_sql("PRAGMA foreign_keys").scalar():
            raise RuntimeError("Disable SQLite foreign_keys before starting this migration transaction")
        with op.batch_alter_table("passkeys") as batch:
            batch.alter_column("created_at", existing_type=sa.DateTime(timezone=True),
                               existing_nullable=False, server_default=default)
    else:
        op.alter_column("passkeys", "created_at", existing_type=sa.DateTime(timezone=True),
                        existing_nullable=False, server_default=default)


def upgrade():
    _set_default(sa.func.now())


def downgrade():
    _set_default(None)
