"""Initial schema

Revision ID: 001
Revises:
Create Date: 2026-06-23
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSON

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("cvss_v3", sa.Float, nullable=False),
        sa.Column("cvss_vector", sa.String, default=""),
        sa.Column("severity", sa.String, nullable=False),
        sa.Column("title", sa.String, nullable=False),
        sa.Column("description", sa.Text, default=""),
        sa.Column("affected_package", JSON, nullable=False),
        sa.Column("sources", JSON, default=list),
        sa.Column("raw_evidence", JSON, default=dict),
        sa.Column("first_seen", sa.DateTime, nullable=False),
    )

    op.create_table(
        "campaigns",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("cve_id", sa.String, sa.ForeignKey("vulnerabilities.id"), nullable=False),
        sa.Column("status", sa.String, nullable=False, default="DISCOVERED"),
        sa.Column("sla_tier", sa.String, nullable=False),
        sa.Column("sla_deadline", sa.DateTime, nullable=True),
        sa.Column("cvss_score", sa.Float, nullable=False),
        sa.Column("current_layer", sa.Integer, default=0),
        sa.Column("merge_order", JSON, default=list),
        sa.Column("blast_radius_report_id", sa.String, default=""),
        sa.Column("remediation_plan_id", sa.String, default=""),
        sa.Column("jira_issue_key", sa.String, default=""),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("updated_at", sa.DateTime, nullable=False),
    )
    op.create_index("ix_campaigns_status", "campaigns", ["status"])
    op.create_index("ix_campaigns_cve_id", "campaigns", ["cve_id"])
    op.create_index("ix_campaigns_sla_tier", "campaigns", ["sla_tier"])

    op.create_table(
        "repo_patches",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("campaign_id", sa.String, sa.ForeignKey("campaigns.id"), nullable=False),
        sa.Column("repo_id", sa.String, nullable=False),
        sa.Column("layer", sa.Integer, nullable=False),
        sa.Column("status", sa.String, nullable=False, default="PENDING"),
        sa.Column("branch", sa.String, default=""),
        sa.Column("commit_sha", sa.String, default=""),
        sa.Column("pr_id", sa.String, default=""),
        sa.Column("pr_url", sa.String, default=""),
        sa.Column("pr_merged_at", sa.DateTime, nullable=True),
        sa.Column("merged_by", sa.String, default=""),
        sa.Column("build_passed", sa.Boolean, nullable=True),
        sa.Column("scan_clean", sa.Boolean, nullable=True),
        sa.Column("assigned_reviewer", sa.String, default=""),
        sa.Column("sla_deadline", sa.DateTime, nullable=True),
        sa.Column("evidence_bundle_id", sa.String, default=""),
        sa.Column("created_at", sa.DateTime, nullable=False),
        sa.Column("updated_at", sa.DateTime, nullable=False),
    )
    op.create_index("ix_repo_patches_campaign_id", "repo_patches", ["campaign_id"])
    op.create_index("ix_repo_patches_status", "repo_patches", ["status"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("campaign_id", sa.String, sa.ForeignKey("campaigns.id"), nullable=False),
        sa.Column("ts", sa.DateTime, nullable=False),
        sa.Column("event", sa.String, nullable=False),
        sa.Column("actor", sa.String, default="system"),
        sa.Column("data", JSON, default=dict),
        sa.Column("ip_address", sa.String, default=""),
        sa.Column("user_agent", sa.String, default=""),
    )
    op.create_index("ix_audit_events_campaign_id", "audit_events", ["campaign_id"])
    op.create_index("ix_audit_events_ts", "audit_events", ["ts"])

    op.create_table(
        "approval_requests",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("campaign_id", sa.String, sa.ForeignKey("campaigns.id"), nullable=False),
        sa.Column("gate", sa.String, nullable=False),
        sa.Column("status", sa.String, nullable=False, default="pending"),
        sa.Column("requested_at", sa.DateTime, nullable=False),
        sa.Column("sla_deadline", sa.DateTime, nullable=True),
        sa.Column("resolved_at", sa.DateTime, nullable=True),
        sa.Column("actor", sa.String, nullable=True),
        sa.Column("payload", JSON, default=dict),
        sa.Column("decision", JSON, nullable=True),
        sa.Column("escalation_chain", JSON, default=list),
    )
    op.create_index("ix_approval_requests_campaign_id", "approval_requests", ["campaign_id"])
    op.create_index("ix_approval_requests_status", "approval_requests", ["status"])

    op.create_table(
        "blast_radius_reports",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("campaign_id", sa.String, sa.ForeignKey("campaigns.id"), nullable=False),
        sa.Column("report", JSON, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
    )

    op.create_table(
        "remediation_plans",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("campaign_id", sa.String, sa.ForeignKey("campaigns.id"), nullable=False),
        sa.Column("status", sa.String, nullable=False, default="ready"),
        sa.Column("plan", JSON, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
    )

    op.create_table(
        "org_policy",
        sa.Column("id", sa.Integer, primary_key=True, default=1),
        sa.Column("policy", JSON, nullable=False),
        sa.Column("updated_at", sa.DateTime, nullable=False),
    )

    op.create_table(
        "jira_issues",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("campaign_id", sa.String, sa.ForeignKey("campaigns.id"), nullable=False),
        sa.Column("issue_url", sa.String, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
    )

    op.create_table(
        "webhook_registrations",
        sa.Column("id", sa.String, primary_key=True),
        sa.Column("url", sa.String, nullable=False),
        sa.Column("events", JSON, nullable=False),
        sa.Column("secret_hash", sa.String, nullable=False),
        sa.Column("active", sa.Boolean, default=True),
        sa.Column("created_at", sa.DateTime, nullable=False),
    )


def downgrade() -> None:
    op.drop_table("webhook_registrations")
    op.drop_table("jira_issues")
    op.drop_table("org_policy")
    op.drop_table("remediation_plans")
    op.drop_table("blast_radius_reports")
    op.drop_table("approval_requests")
    op.drop_table("audit_events")
    op.drop_table("repo_patches")
    op.drop_table("campaigns")
    op.drop_table("vulnerabilities")
