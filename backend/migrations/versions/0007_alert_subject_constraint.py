from alembic import op
import sqlalchemy as sa


revision = "0007_alert_subject_constraint"
down_revision = "0006_alert_subject_key"
branch_labels = None
depends_on = None


def upgrade():
    # Заполняем ключ у старых SSH-предупреждений.
    op.execute("""
        UPDATE public.alerts
        SET subject_key = 'ip:' || src_ip
        WHERE subject_key IS NULL
          AND src_ip IS NOT NULL
    """)

    op.alter_column(
        "alerts",
        "subject_key",
        existing_type=sa.String(255),
        nullable=False,
        schema="public",
    )

    op.alter_column(
        "alerts",
        "src_ip",
        existing_type=sa.String(45),
        nullable=True,
        schema="public",
    )

    op.drop_constraint(
        "uq_alerts_rule_window",
        "alerts",
        type_="unique",
        schema="public",
    )

    op.create_unique_constraint(
        "uq_alerts_rule_window",
        "alerts",
        [
            "rule_id",
            "server_id",
            "subject_key",
            "synthetic",
            "window_end",
        ],
        schema="public",
    )


def downgrade():
    op.drop_constraint(
        "uq_alerts_rule_window",
        "alerts",
        type_="unique",
        schema="public",
    )

    # Откат возможен только при отсутствии предупреждений
    # с пустым src_ip и конфликтов по старому ключу.
    op.alter_column(
        "alerts",
        "src_ip",
        existing_type=sa.String(45),
        nullable=False,
        schema="public",
    )

    op.create_unique_constraint(
        "uq_alerts_rule_window",
        "alerts",
        [
            "rule_id",
            "server_id",
            "src_ip",
            "synthetic",
            "window_end",
        ],
        schema="public",
    )

    op.alter_column(
        "alerts",
        "subject_key",
        existing_type=sa.String(255),
        nullable=True,
        schema="public",
    )
