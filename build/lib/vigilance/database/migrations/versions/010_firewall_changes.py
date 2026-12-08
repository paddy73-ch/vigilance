"""Firewall changes made by Vigilance (with undo data)."""

from alembic import op
import sqlalchemy as sa

revision = "010_firewall_changes"
down_revision = "009_threat_intel"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "firewall_changes",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("inventory_id", sa.Integer(), sa.ForeignKey("inventories.id", ondelete="SET NULL"), nullable=True),
        sa.Column("host_name", sa.String(length=255), nullable=False),
        sa.Column("node", sa.String(length=64), nullable=False),
        sa.Column("guest_type", sa.String(length=8), nullable=False),
        sa.Column("vmid", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("plan", sa.Text(), nullable=False),
        sa.Column("before", sa.Text(), nullable=True),
        sa.Column("message", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=True),
        sa.Column("deadline_at", sa.DateTime(), nullable=True),
        sa.Column("finished_at", sa.DateTime(), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("firewall_changes")
