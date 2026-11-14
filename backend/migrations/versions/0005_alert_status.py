from alembic import op
import sqlalchemy as sa


revision = "0005_alert_status"
down_revision = "0004_alerts"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "alerts",
        sa.Column(
            "status",
            sa.String(16),
            server_default=sa.text("'new'"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        "ck_alerts_status",
        "alerts",
        "status IN ('new', 'in_progress', 'closed')",
    )


def downgrade():
    op.drop_constraint(
        "ck_alerts_status",
        "alerts",
        type_="check",
    )
    op.drop_column("alerts", "status")
