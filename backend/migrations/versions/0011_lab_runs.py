"""Add educational experiment history."""

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0011_lab_runs"
down_revision = "0010_docker_log_dedup"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "lab_runs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("scenario_id", sa.String(100), nullable=False),
        sa.Column("rule_id", sa.String(100), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("actor", sa.String(100), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("expected_windows", sa.Integer(), nullable=False),
        sa.Column("actual_windows", sa.Integer(), nullable=False),
        sa.Column("details", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "event_count >= 0 AND expected_windows >= 0 "
            "AND actual_windows >= 0",
            name="ck_lab_runs_counts",
        ),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_index(
        "ix_lab_runs_created_at",
        "lab_runs",
        ["created_at"],
    )


def downgrade():
    op.drop_index(
        "ix_lab_runs_created_at",
        table_name="lab_runs",
    )
    op.drop_table("lab_runs")
