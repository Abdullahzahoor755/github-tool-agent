"""Add secure sandbox infrastructure foundation records."""

from alembic import op

from github_tool_agent.infrastructure.persistence.sqlalchemy.models import Base

revision = "0004_secure_sandbox"
down_revision = "0003_discovery_inspection"
branch_labels = None
depends_on = None

_TABLES = (
    "sandbox_policies",
    "sandbox_runtime_images",
    "sandbox_sessions",
    "sandbox_workspaces",
    "sandbox_runtime_evidence",
    "sandbox_failures",
    "sandbox_cleanup_records",
)


def upgrade() -> None:
    bind = op.get_bind()
    for table_name in _TABLES:
        Base.metadata.tables[table_name].create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table_name in reversed(_TABLES):
        Base.metadata.tables[table_name].drop(bind=bind, checkfirst=True)
