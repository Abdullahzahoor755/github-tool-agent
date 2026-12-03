"""Persist immutable verified tool catalog registrations."""

from alembic import op
from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint

revision = "0009_tool_catalog"
down_revision = "0008_active_execution"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "catalog_tools",
        Column("tool_id", String(40), primary_key=True),
        Column("owner_id", String(200), nullable=False),
        Column("source_identity", String(40), nullable=False),
        Column("canonical_name", String(80), nullable=False),
        Column("normalized_name", String(80), nullable=False),
        Column("status", String(30), nullable=False),
        Column("revision", Integer, nullable=False),
        Column("next_version", Integer, nullable=False, server_default="0"),
        Column("created_at", DateTime(timezone=True), nullable=False),
        Column("updated_at", DateTime(timezone=True), nullable=False),
        UniqueConstraint(
            "owner_id", "source_identity", "normalized_name", name="uq_catalog_tool_namespace"
        ),
        Index("ix_catalog_tool_lookup", "owner_id", "normalized_name"),
    )
    op.create_table(
        "catalog_tool_versions",
        Column("tool_version_id", String(40), primary_key=True),
        Column("tool_id", String(40), ForeignKey("catalog_tools.tool_id"), nullable=False),
        Column("version_number", Integer, nullable=False),
        Column("artifact_id", String(40), nullable=False),
        Column("artifact_digest", String(80), nullable=False),
        Column("build_job_id", String(40), nullable=False),
        Column("source_snapshot_id", String(40), nullable=False),
        Column("verification_session_id", String(40), nullable=False),
        Column("verification_report_id", String(40), nullable=False),
        Column("verification_report_digest", String(80), nullable=False),
        Column("verification_plan_id", String(40), nullable=False),
        Column("verification_plan_version", String(100), nullable=False),
        Column("status", String(30), nullable=False),
        Column("schema_version", Integer, nullable=False),
        Column("registered_at", DateTime(timezone=True), nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
        UniqueConstraint("tool_id", "version_number", name="uq_catalog_tool_version"),
        UniqueConstraint("tool_id", "artifact_digest", name="uq_catalog_tool_artifact"),
        UniqueConstraint("verification_report_id", name="uq_catalog_version_report"),
        Index("ix_catalog_version_tool", "tool_id", "version_number"),
        Index("ix_catalog_version_artifact", "artifact_digest"),
    )
    op.create_table(
        "tool_registrations",
        Column("registration_id", String(40), primary_key=True),
        Column("request_id", String(100), nullable=False),
        Column("tool_id", String(40), ForeignKey("catalog_tools.tool_id"), nullable=False),
        Column(
            "tool_version_id",
            String(40),
            ForeignKey("catalog_tool_versions.tool_version_id"),
            nullable=False,
        ),
        Column("verification_report_id", String(40), nullable=False),
        Column("registration_digest", String(80), nullable=False),
        Column("policy_version", String(100), nullable=False),
        Column("registered_by", String(200), nullable=False),
        Column("created_at", DateTime(timezone=True), nullable=False),
        UniqueConstraint("request_id", name="uq_catalog_registration_request"),
        UniqueConstraint("verification_report_id", name="uq_catalog_registration_report"),
        UniqueConstraint("tool_version_id", name="uq_catalog_registration_version"),
        Index("ix_catalog_registration_report", "verification_report_id"),
    )


def downgrade() -> None:
    op.drop_table("tool_registrations")
    op.drop_table("catalog_tool_versions")
    op.drop_table("catalog_tools")
