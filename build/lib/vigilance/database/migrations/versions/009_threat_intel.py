"""Threat intelligence: CISA KEV and FIRST EPSS."""

from alembic import op
import sqlalchemy as sa

revision = "009_threat_intel"
down_revision = "008_action_snapshot"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "kev_entries",
        sa.Column("cve_id", sa.String(length=64), primary_key=True),
        sa.Column("date_added", sa.Date(), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("ransomware", sa.String(length=16), nullable=True),
        sa.Column("name", sa.String(length=512), nullable=True),
        sa.Column("required_action", sa.Text(), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
    )
    op.create_table(
        "epss_scores",
        sa.Column("cve_id", sa.String(length=64), primary_key=True),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=False),
        sa.Column("score_date", sa.Date(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("epss_scores")
    op.drop_table("kev_entries")
