from alembic import op
import sqlalchemy as sa


revision = "0008_alert_status_history"
down_revision = "0007_alert_subject_constraint"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "alert_status_history",
        sa.Column("id", sa.BigInteger(), primary_key=True),
        sa.Column("alert_id", sa.Uuid(), nullable=False),
        sa.Column("previous_status", sa.String(16), nullable=False),
        sa.Column("new_status", sa.String(16), nullable=False),
        sa.Column("actor", sa.String(100), nullable=False),
        sa.Column(
            "changed_at", sa.DateTime(timezone=True),
            nullable=False, server_default=sa.func.clock_timestamp(),
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"], ["public.alerts.id"], ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "(previous_status = 'new' AND new_status = 'in_progress') OR "
            "(previous_status = 'in_progress' AND new_status = 'closed')",
            name="ck_alert_status_history_transition",
        ),
        schema="public",
    )
    op.create_index(
        "ix_alert_status_history_alert_id_id", "alert_status_history",
        ["alert_id", "id"], schema="public",
    )
    op.execute("""
        CREATE FUNCTION public.reject_alert_status_history_mutation()
        RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'Alert status history is append-only';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER alert_status_history_append_only
        BEFORE UPDATE OR DELETE OR TRUNCATE ON public.alert_status_history
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.reject_alert_status_history_mutation()
    """)


def downgrade():
    op.drop_table("alert_status_history", schema="public")
    op.execute("DROP FUNCTION public.reject_alert_status_history_mutation()")
