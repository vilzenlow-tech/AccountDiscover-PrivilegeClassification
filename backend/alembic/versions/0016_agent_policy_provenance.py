"""Track enrolled-agent provenance independently of central discovery jobs."""
import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("password_policies", sa.Column("connector_agent_job_id", sa.Uuid(), nullable=True))
    op.create_foreign_key("fk_policy_connector_agent_job", "password_policies", "connector_agent_jobs",
                          ["connector_agent_job_id"], ["id"], ondelete="SET NULL")
    op.create_index("ix_password_policies_connector_agent_job_id", "password_policies", ["connector_agent_job_id"])


def downgrade():
    op.drop_index("ix_password_policies_connector_agent_job_id", table_name="password_policies")
    op.drop_constraint("fk_policy_connector_agent_job", "password_policies", type_="foreignkey")
    op.drop_column("password_policies", "connector_agent_job_id")
