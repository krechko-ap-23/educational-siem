from alembic import op
import sqlalchemy as sa


revision = "0003_journald_dedup"
down_revision = "0002_agent_auth"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index(
        "uq_events_journald_cursor",
        "events",
        [
            "agent_id",
            sa.text("(payload ->> 'journal_cursor')"),
        ],
        unique=True,
        postgresql_where=sa.text(
            "source = 'linux.journald' "
            "AND NULLIF(payload ->> 'journal_cursor', '') IS NOT NULL"
        ),
    )


def downgrade():
    op.drop_index(
        "uq_events_journald_cursor",
        table_name="events",
    )
