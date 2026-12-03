"""Collapse legacy duplicate catalog identities and enforce canonical uniqueness."""

from alembic import op

from github_tool_agent.infrastructure.persistence.sqlalchemy.catalog_deduplication import (
    deduplicate_catalog,
)

revision = "0013_catalog_canonical_identity"
down_revision = "0012_execution_foreign_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    deduplicate_catalog(op.get_bind())
    op.create_index(
        "uq_catalog_tool_identity",
        "catalog_tools",
        ["source_identity", "normalized_name"],
        unique=True,
    )
    op.create_index(
        "uq_catalog_version_artifact_digest",
        "catalog_tool_versions",
        ["artifact_digest"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_catalog_version_artifact_digest", table_name="catalog_tool_versions")
    op.drop_index("uq_catalog_tool_identity", table_name="catalog_tools")
