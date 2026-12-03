"""Persist logical active validator execution and cancellation intent."""

from alembic import op
from sqlalchemy import Column, String, inspect

revision = "0008_active_execution"
down_revision = "0007_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    existing = {
        item["name"]
        for item in inspect(op.get_bind()).get_columns("verification_execution_attempts")
    }
    additions = (
        Column("active_execution_id", String(100)),
        Column("active_validator_id", String(100)),
        Column("active_execution_started_at", String(40)),
        Column("cancellation_requested_at", String(40)),
    )
    with op.batch_alter_table("verification_execution_attempts") as batch:
        for column in additions:
            if column.name not in existing:
                batch.add_column(column)


def downgrade() -> None:
    existing = {
        item["name"]
        for item in inspect(op.get_bind()).get_columns("verification_execution_attempts")
    }
    with op.batch_alter_table("verification_execution_attempts") as batch:
        for name in (
            "cancellation_requested_at",
            "active_execution_started_at",
            "active_validator_id",
            "active_execution_id",
        ):
            if name in existing:
                batch.drop_column(name)
