"""Add fix_all tracking columns to scans table."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = "004"
down_revision = "003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("scans", sa.Column("fix_all_status", sa.String, nullable=False, server_default="none"))
    op.add_column("scans", sa.Column("fix_all_result", JSONB, nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "fix_all_result")
    op.drop_column("scans", "fix_all_status")
