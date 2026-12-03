"""Add durable verification execution attempts, evidence, and reports."""

from alembic import op
from sqlalchemy import (
    CheckConstraint,
    Column,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)

revision = "0007_verification"
down_revision = "0006_build_reuse"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "verification_execution_attempts",
        Column("attempt_id", String(40), primary_key=True),
        Column("verification_session_id", String(100), nullable=False, unique=True),
        Column("sandbox_session_id", String(100), nullable=False),
        Column("workspace_id", String(100), nullable=False),
        Column("reservation_id", String(100), nullable=False),
        Column("artifact_id", String(100), nullable=False),
        Column("artifact_digest", String(71), nullable=False),
        Column("plan_id", String(100), nullable=False),
        Column("plan_digest", String(71), nullable=False),
        Column("pack_id", String(100), nullable=False),
        Column("pack_version", String(100), nullable=False),
        Column("status", String(30), nullable=False),
        Column("version", Integer, nullable=False),
        Column("context_json", Text, nullable=False),
        Column("started_at", String(40)),
        Column("completed_at", String(40)),
        Column("cleanup_status", String(20), nullable=False, server_default="PENDING"),
        Column("cleanup_failure_code", String(100)),
        Column("created_at", String(40), nullable=False),
        Column("updated_at", String(40), nullable=False),
        CheckConstraint(
            "status IN ('READY_FOR_VALIDATION','VALIDATING','VERIFIED',"
            "'REJECTED','FAILED','CANCELLED')",
            name="ck_verification_attempt_status",
        ),
        CheckConstraint("version > 0", name="ck_verification_attempt_version"),
        CheckConstraint(
            "cleanup_status IN ('PENDING','SUCCEEDED','FAILED')",
            name="ck_verification_cleanup_status",
        ),
    )
    op.create_table(
        "verification_validator_evidence",
        Column("evidence_id", String(80), primary_key=True),
        Column(
            "attempt_id",
            String(40),
            ForeignKey("verification_execution_attempts.attempt_id", ondelete="CASCADE"),
            nullable=False,
        ),
        Column("verification_session_id", String(100), nullable=False),
        Column("validator_id", String(100), nullable=False),
        Column("validator_version", String(100), nullable=False),
        Column("execution_order", Integer, nullable=False),
        Column("disposition", String(30), nullable=False),
        Column("canonical_evidence_json", Text, nullable=False),
        Column("evidence_digest", String(71), nullable=False),
        Column("created_at", String(40), nullable=False),
        UniqueConstraint(
            "attempt_id", "validator_id", "execution_order", name="uq_verification_evidence"
        ),
        CheckConstraint("execution_order > 0", name="ck_verification_evidence_order"),
        CheckConstraint(
            "disposition IN ('ACCEPTED','REJECTED','FAILED','CANCELLED','NOT_RUN')",
            name="ck_verification_evidence_disposition",
        ),
    )
    op.create_table(
        "verification_reports",
        Column("report_id", String(80), primary_key=True),
        Column(
            "attempt_id",
            String(40),
            ForeignKey("verification_execution_attempts.attempt_id", ondelete="RESTRICT"),
            nullable=False,
            unique=True,
        ),
        Column("verification_session_id", String(100), nullable=False, unique=True),
        Column("outcome", String(20), nullable=False),
        Column("canonical_report_json", Text, nullable=False),
        Column("evidence_digest", String(71), nullable=False),
        Column("schema_version", Integer, nullable=False),
        Column("completed_at", String(40), nullable=False),
        Column("created_at", String(40), nullable=False),
        CheckConstraint(
            "outcome IN ('VERIFIED','REJECTED','FAILED','CANCELLED')",
            name="ck_verification_report_outcome",
        ),
        CheckConstraint("schema_version > 0", name="ck_verification_report_schema"),
    )
    op.create_index("ix_verification_attempt_status", "verification_execution_attempts", ["status"])
    op.create_index(
        "ix_verification_evidence_order",
        "verification_validator_evidence",
        ["attempt_id", "execution_order"],
    )
    op.create_index(
        "ix_verification_report_session", "verification_reports", ["verification_session_id"]
    )


def downgrade() -> None:
    op.drop_table("verification_reports")
    op.drop_table("verification_validator_evidence")
    op.drop_table("verification_execution_attempts")
