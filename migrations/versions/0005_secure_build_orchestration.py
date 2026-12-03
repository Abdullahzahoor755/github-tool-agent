"""Add secure build orchestration persistence records."""

from alembic import op

from github_tool_agent.infrastructure.persistence.sqlalchemy.models import Base

revision = "0005_secure_build"
down_revision = "0004_secure_sandbox"
branch_labels = None
depends_on = None

_TABLES = (
    "build_plans",
    "build_jobs",
    "build_plan_steps",
    "build_runtime_detections",
    "build_dependency_records",
    "build_policy_decisions",
    "build_step_executions",
    "build_logs",
    "build_resource_evidence",
    "build_artifacts",
    "build_failures",
    "build_cache_entries",
    "build_cleanup_records",
)


def upgrade() -> None:
    bind = op.get_bind()
    for table_name in _TABLES:
        Base.metadata.tables[table_name].create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table_name in reversed(_TABLES):
        Base.metadata.tables[table_name].drop(bind=bind, checkfirst=True)
