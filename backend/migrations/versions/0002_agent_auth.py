from alembic import op
import sqlalchemy as sa


revision = "0002_agent_auth"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "agents",
        sa.Column("token_hash", sa.String(64), nullable=True),
    )
    op.add_column(
        "agents",
        sa.Column(
            "is_active",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
    )
    op.create_unique_constraint(
        "uq_agents_token_hash",
        "agents",
        ["token_hash"],
    )


def downgrade():
    op.drop_constraint(
        "uq_agents_token_hash",
        "agents",
        type_="unique",
    )
    op.drop_column("agents", "is_active")
    op.drop_column("agents", "token_hash")
