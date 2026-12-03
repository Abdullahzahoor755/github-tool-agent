"""Strengthen durable execution attempt constraints."""

from alembic import op

revision = "0011_execution_attempt_integrity"
down_revision = "0010_execution_attempts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("execution_attempts") as batch:
        batch.create_unique_constraint(
            "uq_execution_attempt_request_number",
            ["execution_request_id", "attempt_number"],
        )
        batch.create_check_constraint("ck_execution_attempt_positive_number", "attempt_number >= 1")


def downgrade() -> None:
    with op.batch_alter_table("execution_attempts") as batch:
        batch.drop_constraint("ck_execution_attempt_positive_number", type_="check")
        batch.drop_constraint("uq_execution_attempt_request_number", type_="unique")
