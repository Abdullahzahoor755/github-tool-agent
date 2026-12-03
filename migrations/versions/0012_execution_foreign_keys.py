"""Add physical foreign keys for the durable execution aggregate."""

from alembic import op

revision = "0012_execution_foreign_keys"
down_revision = "0011_execution_attempt_integrity"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("execution_plan_snapshots") as batch:
        batch.create_foreign_key(
            "fk_execution_snapshot_request",
            "execution_requests",
            ["execution_request_id"],
            ["execution_request_id"],
        )
    with op.batch_alter_table("execution_attempts") as batch:
        batch.create_foreign_key(
            "fk_execution_attempt_request",
            "execution_requests",
            ["execution_request_id"],
            ["execution_request_id"],
        )


def downgrade() -> None:
    with op.batch_alter_table("execution_attempts") as batch:
        batch.drop_constraint("fk_execution_attempt_request", type_="foreignkey")
    with op.batch_alter_table("execution_plan_snapshots") as batch:
        batch.drop_constraint("fk_execution_snapshot_request", type_="foreignkey")
