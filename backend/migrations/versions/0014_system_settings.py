"""Add persistent system settings."""

from alembic import op
import sqlalchemy as sa


revision = "0014_system_settings"
down_revision = "0013_rule_settings"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "system_settings",
        sa.Column(
            "id",
            sa.Integer(),
            nullable=False,
            autoincrement=False,
        ),
        sa.Column(
            "agent_recent_minutes",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("5"),
        ),
        sa.Column(
            "updated_by",
            sa.String(100),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.clock_timestamp(),
        ),
        sa.CheckConstraint(
            "id = 1",
            name="ck_system_settings_singleton",
        ),
        sa.CheckConstraint(
            "agent_recent_minutes BETWEEN 1 AND 60",
            name="ck_system_settings_recent_minutes",
        ),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade():
    op.drop_table("system_settings")
