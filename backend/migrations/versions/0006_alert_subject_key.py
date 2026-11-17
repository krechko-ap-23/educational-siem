from alembic import op
import sqlalchemy as sa


revision = "0006_alert_subject_key"
down_revision = "0005_alert_status"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "alerts",
        sa.Column(
            "subject_key",
            sa.String(255),
            nullable=True,
        ),
        schema="public",
    )

    # Сохраняем группировку существующих SSH-предупреждений.
    op.execute("""
        UPDATE public.alerts
        SET subject_key = 'ip:' || src_ip
        WHERE subject_key IS NULL
    """)


def downgrade():
    op.drop_column(
        "alerts",
        "subject_key",
        schema="public",
    )
