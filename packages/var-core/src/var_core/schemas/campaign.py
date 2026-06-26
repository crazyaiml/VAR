from enum import StrEnum
from datetime import datetime
from pydantic import BaseModel, Field


class CampaignStatus(StrEnum):
    DISCOVERED = "DISCOVERED"
    ANALYZING = "ANALYZING"
    AWAITING_SCOPE = "AWAITING_SCOPE"
    PLANNING = "PLANNING"
    AWAITING_PLAN = "AWAITING_PLAN"
    IN_PROGRESS = "IN_PROGRESS"
    VALIDATING = "VALIDATING"
    BLOCKED = "BLOCKED"
    PR_OPEN = "PR_OPEN"
    STALLED = "STALLED"
    RESOLVED = "RESOLVED"
    ABANDONED = "ABANDONED"

    @property
    def is_terminal(self) -> bool:
        return self in (CampaignStatus.RESOLVED, CampaignStatus.ABANDONED)

    @property
    def is_hil_gate(self) -> bool:
        return self in (
            CampaignStatus.AWAITING_SCOPE,
            CampaignStatus.AWAITING_PLAN,
            CampaignStatus.BLOCKED,
            CampaignStatus.STALLED,
        )


class SLATier(StrEnum):
    CRITICAL = "critical"   # CVSS >= 9.0  — 4h scope, 8h full
    HIGH = "high"           # CVSS 7.0-8.9 — 24h scope, 48h full
    MEDIUM = "medium"       # CVSS 4.0-6.9 — 72h scope, 7d full
    LOW = "low"             # CVSS < 4.0   — 72h scope, 30d full


class RepoPatchStatus(StrEnum):
    PENDING = "PENDING"         # waiting for upstream layer
    QUEUED = "QUEUED"           # ready to start
    PATCHING = "PATCHING"
    TESTING = "TESTING"
    PR_OPEN = "PR_OPEN"
    MERGED = "MERGED"
    PATCH_FAILED = "PATCH_FAILED"
    TEST_FAILED = "TEST_FAILED"
    REJECTED = "REJECTED"
    SKIPPED = "SKIPPED"


class RepoPatch(BaseModel):
    id: str
    campaign_id: str
    repo_id: str
    layer: int
    status: RepoPatchStatus = RepoPatchStatus.PENDING
    branch: str = ""
    commit_sha: str = ""
    pr_id: str = ""
    pr_url: str = ""
    pr_merged_at: datetime | None = None
    merged_by: str = ""
    build_passed: bool | None = None
    scan_clean: bool | None = None
    assigned_reviewer: str = ""
    sla_deadline: datetime | None = None
    evidence_bundle_id: str = ""
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)


class ApprovalGate(StrEnum):
    SCOPE = "SCOPE"
    PLAN = "PLAN"
    UNBLOCK = "UNBLOCK"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    MODIFIED = "modified"
    ESCALATED = "escalated"
    EXPIRED = "expired"


class EscalationStep(BaseModel):
    level: int
    recipients: list[str]
    trigger_at: datetime
    notified_at: datetime | None = None


class ApprovalRequest(BaseModel):
    id: str
    campaign_id: str
    gate: ApprovalGate
    status: ApprovalStatus = ApprovalStatus.PENDING
    requested_at: datetime = Field(default_factory=datetime.utcnow)
    sla_deadline: datetime | None = None
    resolved_at: datetime | None = None
    actor: str | None = None
    payload: dict = Field(default_factory=dict)
    decision: dict | None = None
    escalation_chain: list[EscalationStep] = Field(default_factory=list)


class AuditEvent(BaseModel):
    id: str
    campaign_id: str
    ts: datetime = Field(default_factory=datetime.utcnow)
    event: str
    actor: str = "system"
    data: dict = Field(default_factory=dict)
    ip_address: str = ""
    user_agent: str = ""


class Campaign(BaseModel):
    id: str
    cve_id: str
    status: CampaignStatus = CampaignStatus.DISCOVERED
    sla_tier: SLATier
    sla_deadline: datetime | None = None
    cvss_score: float
    current_layer: int = 0
    merge_order: list[list[str]] = Field(default_factory=list)

    blast_radius_report_id: str = ""
    remediation_plan_id: str = ""
    jira_issue_key: str = ""

    repo_patches: list[RepoPatch] = Field(default_factory=list)
    audit_events: list[AuditEvent] = Field(default_factory=list)

    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)

    @classmethod
    def sla_tier_from_cvss(cls, cvss: float) -> SLATier:
        if cvss >= 9.0:
            return SLATier.CRITICAL
        if cvss >= 7.0:
            return SLATier.HIGH
        if cvss >= 4.0:
            return SLATier.MEDIUM
        return SLATier.LOW
