"""Authentication activity and retention policy."""
import sqlalchemy as sa

from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("authentication_policy", sa.Column(
        "activity_retention_days", sa.Integer(), nullable=False, server_default="90"))
    op.create_check_constraint(
        "ck_authentication_policy_activity_retention_days",
        "authentication_policy",
        "activity_retention_days BETWEEN 1 AND 365",
    )
    op.create_table("authentication_activities",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("passkey_id", sa.Uuid(), sa.ForeignKey("passkeys.id", ondelete="SET NULL"), nullable=True),
        sa.Column("method", sa.String(16), nullable=False),
        sa.Column("environment_hash", sa.String(64), nullable=False),
        sa.Column("browser", sa.String(80), nullable=False),
        sa.Column("operating_system", sa.String(80), nullable=False),
        sa.Column("new_environment", sa.Boolean(), nullable=False),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("method IN ('password', 'passkey')"),
    )
    op.create_index("ix_authentication_activities_user_id", "authentication_activities", ["user_id"])
    op.create_index("ix_authentication_activities_environment_hash", "authentication_activities", ["environment_hash"])
    op.create_index("ix_authentication_activities_occurred_at", "authentication_activities", ["occurred_at"])


def downgrade():
    op.drop_index("ix_authentication_activities_occurred_at", table_name="authentication_activities")
    op.drop_index("ix_authentication_activities_environment_hash", table_name="authentication_activities")
    op.drop_index("ix_authentication_activities_user_id", table_name="authentication_activities")
    op.drop_table("authentication_activities")
    op.drop_constraint("ck_authentication_policy_activity_retention_days", "authentication_policy", type_="check")
    op.drop_column("authentication_policy", "activity_retention_days")
