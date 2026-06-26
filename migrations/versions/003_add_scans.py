"""Add scans table

Revision ID: 003
Revises: 002
Create Date: 2026-06-25
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSON

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "scans",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("repo_url", sa.String, nullable=False),
        sa.Column("branch", sa.String, nullable=False, server_default="main"),
        sa.Column("scanner", sa.String, nullable=False),
        sa.Column("status", sa.String, nullable=False, server_default="queued"),
        sa.Column("error", sa.Text, nullable=False, server_default=""),
        sa.Column("vulns_found", sa.Integer, nullable=False, server_default="0"),
        sa.Column("campaigns_created", sa.Integer, nullable=False, server_default="0"),
        sa.Column("result_campaigns", JSON, nullable=False, server_default="[]"),
        sa.Column("submitted_by", sa.String, nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("updated_at", sa.DateTime, nullable=False),
    )
    op.create_index("ix_scans_status", "scans", ["status"])
    op.create_index("ix_scans_created_at", "scans", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_scans_created_at", "scans")
    op.drop_index("ix_scans_status", "scans")
    op.drop_table("scans")
