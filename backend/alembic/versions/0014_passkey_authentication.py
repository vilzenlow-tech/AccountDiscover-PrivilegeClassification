"""Passkeys and application authentication policy."""
from alembic import op
import sqlalchemy as sa

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("authentication_policy",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("method", sa.String(16), nullable=False),
        sa.CheckConstraint("id = 1"),
        sa.CheckConstraint("method IN ('password', 'passkey', 'either')"))
    op.execute("INSERT INTO authentication_policy (id, method) VALUES (1, 'password')")
    op.create_table("passkeys",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("credential_id", sa.LargeBinary(), unique=True, nullable=False),
        sa.Column("public_key", sa.LargeBinary(), nullable=False),
        sa.Column("sign_count", sa.BigInteger(), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True))
    op.create_index("ix_passkeys_user_id", "passkeys", ["user_id"])
    op.create_table("authentication_challenges",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=True),
        sa.Column("purpose", sa.String(16), nullable=False),
        sa.Column("challenge", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_authentication_challenges_expires_at", "authentication_challenges", ["expires_at"])
    op.create_table("authentication_rate_limits",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_authentication_rate_limits_expires_at", "authentication_rate_limits", ["expires_at"])


def downgrade():
    op.drop_table("authentication_rate_limits")
    op.drop_table("authentication_challenges")
    op.drop_table("passkeys")
    op.drop_table("authentication_policy")
