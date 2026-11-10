from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision = "0004_alerts"
down_revision = "0003_journald_dedup"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "alerts",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("rule_id", sa.String(100), nullable=False),
        sa.Column("server_id", sa.Uuid(), nullable=False),
        sa.Column("src_ip", sa.String(45), nullable=False),
        sa.Column("synthetic", sa.Boolean(), nullable=False),
        sa.Column(
            "window_start",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "window_end",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column(
            "evidence_ids",
            postgresql.JSONB(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.ForeignKeyConstraint(
            ["server_id"],
            ["servers.id"],
            ondelete="RESTRICT",
        ),
        sa.UniqueConstraint(
            "rule_id",
            "server_id",
            "src_ip",
            "synthetic",
            "window_end",
            name="uq_alerts_rule_window",
        ),
        sa.CheckConstraint(
            "event_count >= 1",
            name="ck_alerts_event_count",
        ),
        sa.CheckConstraint(
            "window_start <= window_end",
            name="ck_alerts_window_order",
        ),
    )
    op.create_index(
        "ix_alerts_created_at",
        "alerts",
        ["created_at"],
    )


def downgrade():
    op.drop_index(
        "ix_alerts_created_at",
        table_name="alerts",
    )
    op.drop_table("alerts")
