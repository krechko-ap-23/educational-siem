from alembic import op
import sqlalchemy as sa


revision = "0010_docker_log_dedup"
down_revision = "0009_alert_closure_note"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index(
        "uq_events_docker_log_id",
        "events",
        [
            "agent_id",
            sa.text("(payload ->> 'docker_log_id')"),
        ],
        unique=True,
        postgresql_where=sa.text(
            "source IN ("
            "'nginx.access', "
            "'nginx.error', "
            "'docker.container'"
            ") "
            "AND NULLIF(payload ->> 'docker_log_id', '') "
            "IS NOT NULL"
        ),
    )


def downgrade():
    op.drop_index(
        "uq_events_docker_log_id",
        table_name="events",
    )
