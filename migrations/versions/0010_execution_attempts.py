from alembic import op
from sqlalchemy import Column, Integer, String, Text, UniqueConstraint

revision = "0010_execution_attempts"
down_revision = "0009_tool_catalog"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "execution_requests",
        Column("execution_request_id", String(40), primary_key=True),
        Column("request_id", String(100), nullable=False),
        Column("owner_id", String(200), nullable=False),
        Column("request_fingerprint", String(80), nullable=False),
        Column("plan_digest", String(80), nullable=False),
        Column("created_at", String(80), nullable=False),
        UniqueConstraint("request_id", name="uq_execution_request_id"),
    )
    op.create_table(
        "execution_plan_snapshots",
        Column("execution_request_id", String(40), primary_key=True),
        Column("payload", Text, nullable=False),
    )
    op.create_table(
        "execution_attempts",
        Column("execution_attempt_id", String(40), primary_key=True),
        Column("execution_request_id", String(40), nullable=False),
        Column("owner_id", String(200), nullable=False),
        Column("tool_id", String(40), nullable=False),
        Column("tool_version_id", String(40), nullable=False),
        Column("artifact_id", String(40), nullable=False),
        Column("plan_digest", String(80), nullable=False),
        Column("status", String(40), nullable=False),
        Column("attempt_number", Integer, nullable=False),
        Column("created_at", String(80), nullable=False),
        UniqueConstraint("execution_request_id", name="uq_execution_attempt_request"),
    )


def downgrade() -> None:
    op.drop_table("execution_attempts")
    op.drop_table("execution_plan_snapshots")
    op.drop_table("execution_requests")
