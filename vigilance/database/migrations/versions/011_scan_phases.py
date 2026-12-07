"""Scan log: how long each step of a scan took."""

from alembic import op
import sqlalchemy as sa

revision = "011_scan_phases"
down_revision = "010_firewall_changes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scan_runs", sa.Column("phases", sa.Text(), nullable=True))
    # runs cut off by a restart stayed "running" forever
    op.execute("UPDATE scan_runs SET status = 'failed', error_message = 'Abgebrochen (Neustart während des Scans)' "
               "WHERE status = 'running'")


def downgrade() -> None:
    op.drop_column("scan_runs", "phases")
