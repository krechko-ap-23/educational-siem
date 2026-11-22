from alembic import op
import sqlalchemy as sa


revision = "0009_alert_closure_note"
down_revision = "0008_alert_status_history"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "alert_status_history", sa.Column("closure_note", sa.String(500)),
        schema="public",
    )
    op.create_check_constraint(
        "ck_alert_status_history_closure_note", "alert_status_history",
        "closure_note IS NULL OR new_status = 'closed'", schema="public",
    )


def downgrade():
    op.drop_constraint(
        "ck_alert_status_history_closure_note", "alert_status_history",
        type_="check", schema="public",
    )
    op.drop_column("alert_status_history", "closure_note", schema="public")
