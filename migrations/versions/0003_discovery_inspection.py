"""Add autonomous discovery, ranking, and static inspection records."""

from alembic import op

from github_tool_agent.infrastructure.persistence.sqlalchemy.models import Base

revision = "0003_discovery_inspection"
down_revision = "0002_secure_acquisition"
branch_labels = None
depends_on = None

_TABLES = (
    "discovery_sessions",
    "discovery_queries",
    "repository_candidates",
    "candidate_scores",
    "inspection_reports",
    "inspection_findings",
    "detected_dependencies",
    "detected_entrypoints",
    "detected_capabilities",
    "inspection_evidence",
)


def upgrade() -> None:
    bind = op.get_bind()
    for table_name in _TABLES:
        Base.metadata.tables[table_name].create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table_name in reversed(_TABLES):
        Base.metadata.tables[table_name].drop(bind=bind, checkfirst=True)
