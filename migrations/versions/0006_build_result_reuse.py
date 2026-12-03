"""Permit independently audited jobs to reuse one canonical successful plan."""

from alembic import op
from sqlalchemy import JSON, Column, String, inspect, text

revision = "0006_build_reuse"
down_revision = "0005_secure_build"
branch_labels = None
depends_on = None

_INDEX = "uq_build_success_source_plan"


def upgrade() -> None:
    bind = op.get_bind()
    inspector = inspect(bind)
    indexes = {item["name"] for item in inspector.get_indexes("build_jobs")}
    if _INDEX in indexes:
        op.drop_index(_INDEX, table_name="build_jobs")
    detection_columns = {item["name"] for item in inspector.get_columns("build_runtime_detections")}
    if "runtime_constraints" not in detection_columns:
        with op.batch_alter_table("build_runtime_detections") as batch:
            batch.add_column(
                Column("runtime_constraints", JSON(), nullable=False, server_default="[]")
            )
    additions = {
        "build_jobs": [Column("repository_snapshot_id", String(40), nullable=True)],
        "build_plan_steps": [
            Column("step_type", String(40), nullable=False, server_default="BUILD"),
            Column(
                "filesystem_permissions",
                JSON(),
                nullable=False,
                server_default='["READ_BUILD","WRITE_CACHE","WRITE_OUTPUT"]',
            ),
            Column("expected_exit_codes", JSON(), nullable=False, server_default="[0]"),
            Column("log_policy", String(40), nullable=False, server_default="BOUNDED_REDACTED"),
            Column("retry_policy", String(40), nullable=False, server_default="NEVER_AUTOMATIC"),
        ],
        "build_artifacts": [
            Column("verification_state", String(30), nullable=False, server_default="VERIFIED"),
            Column("provenance", JSON(), nullable=False, server_default="[]"),
        ],
    }
    for table_name, columns in additions.items():
        existing = {item["name"] for item in inspect(bind).get_columns(table_name)}
        with op.batch_alter_table(table_name) as batch:
            for column in columns:
                if column.name not in existing:
                    batch.add_column(column)


def downgrade() -> None:
    bind = op.get_bind()
    removals = {
        "build_artifacts": ["provenance", "verification_state"],
        "build_plan_steps": [
            "retry_policy",
            "log_policy",
            "expected_exit_codes",
            "filesystem_permissions",
            "step_type",
        ],
        "build_jobs": ["repository_snapshot_id"],
    }
    for table_name, names in removals.items():
        existing = {item["name"] for item in inspect(bind).get_columns(table_name)}
        with op.batch_alter_table(table_name) as batch:
            for name in names:
                if name in existing:
                    batch.drop_column(name)
    detection_columns = {
        item["name"] for item in inspect(bind).get_columns("build_runtime_detections")
    }
    if "runtime_constraints" in detection_columns:
        with op.batch_alter_table("build_runtime_detections") as batch:
            batch.drop_column("runtime_constraints")
    indexes = {item["name"] for item in inspect(bind).get_indexes("build_jobs")}
    if _INDEX not in indexes:
        op.create_index(
            _INDEX,
            "build_jobs",
            ["source_digest", "plan_id"],
            unique=True,
            sqlite_where=text("state = 'SUCCEEDED' AND plan_id IS NOT NULL"),
            postgresql_where=text("state = 'SUCCEEDED' AND plan_id IS NOT NULL"),
        )
