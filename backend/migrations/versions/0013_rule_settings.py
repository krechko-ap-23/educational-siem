"""Add detection rule settings."""

from alembic import op
import sqlalchemy as sa


revision = "0013_rule_settings"
down_revision = "0012_operator_audit"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "rule_settings",
        sa.Column("rule_id", sa.String(100), nullable=False),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.true(),
        ),
        sa.Column("threshold", sa.Integer(), nullable=True),
        sa.Column("window_seconds", sa.Integer(), nullable=True),
        sa.Column(
            "parameters_since",
            sa.DateTime(timezone=True),
            nullable=True,
        ),
        sa.CheckConstraint(
            '(threshold IS NULL AND window_seconds IS NULL) OR (threshold IS NOT NULL AND window_seconds IS NOT NULL AND threshold BETWEEN 2 AND 100 AND window_seconds BETWEEN 10 AND 3600)',
            name="ck_rule_settings_parameters",
        ),
        sa.Column("updated_by", sa.String(100), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.clock_timestamp(),
        ),
        sa.PrimaryKeyConstraint("rule_id"),
    )


def downgrade():
    op.drop_table("rule_settings")
