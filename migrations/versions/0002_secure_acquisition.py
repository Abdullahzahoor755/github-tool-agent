"""Add secure repository acquisition and provenance records."""

import sqlalchemy as sa
from alembic import op

from github_tool_agent.infrastructure.persistence.sqlalchemy.models import Base

revision = "0002_secure_acquisition"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("acquisition_sessions")}
    additions = {
        "attempt_count": sa.Column(
            "attempt_count", sa.Integer(), nullable=False, server_default="0"
        ),
        "retryable": sa.Column(
            "retryable", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
        "failure_stage": sa.Column("failure_stage", sa.String(50)),
        "last_attempt_at": sa.Column("last_attempt_at", sa.DateTime(timezone=True)),
    }
    for name, column in additions.items():
        if name not in columns:
            op.add_column("acquisition_sessions", column)
    for table_name in ("repository_snapshots", "source_artifacts", "acquisition_evidence"):
        Base.metadata.tables[table_name].create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    tables = set(sa.inspect(bind).get_table_names())
    for table_name in ("acquisition_evidence", "source_artifacts", "repository_snapshots"):
        if table_name in tables:
            op.drop_table(table_name)
    columns = {column["name"] for column in sa.inspect(bind).get_columns("acquisition_sessions")}
    for name in ("last_attempt_at", "failure_stage", "retryable", "attempt_count"):
        if name in columns:
            op.drop_column("acquisition_sessions", name)
