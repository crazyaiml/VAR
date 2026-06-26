"""
All Redis Streams message schemas.
Every message has: job_id, campaign_id, correlation_id.
Large payloads (BlastRadiusReport, RemediationPlan) are stored in Postgres
and referenced by ID — not embedded in the message.
"""
from pydantic import BaseModel, Field
from .vulnerability import AffectedPackage


class _BaseMsg(BaseModel):
    job_id: str
    campaign_id: str
    correlation_id: str = ""


class _BaseResult(_BaseMsg):
    pass


class _ErrorDetail(BaseModel):
    code: str
    message: str
    details: dict = Field(default_factory=dict)


# ── Dep Graph ──────────────────────────────────────────────────────

class BlastRadiusRequestedMsg(_BaseMsg):
    vulnerable_package: AffectedPackage
    org_scope: str
    max_hop_distance: int = 5
    include_archived_repos: bool = False


class BlastRadiusCompletedMsg(_BaseResult):
    brr_id: str
    flags: dict = Field(default_factory=dict)   # BlastRadiusFlags as dict


class BlastRadiusFailedMsg(_BaseResult):
    error: _ErrorDetail


# ── Planner ────────────────────────────────────────────────────────

class PlanRequestedMsg(_BaseMsg):
    brr_id: str                 # fetch BlastRadiusReport from Postgres by this ID
    org_policy: dict = Field(default_factory=dict)


class PlanCompletedMsg(_BaseResult):
    plan_id: str


class PlanFailedMsg(_BaseResult):
    error: _ErrorDetail


# ── Fix Agent ─────────────────────────────────────────────────────

class SandboxConfig(BaseModel):
    type: str = "docker"        # "docker" | "firecracker"
    image: str = ""
    network_policy: str = "registry_only"
    timeout_seconds: int = 900


class RepoInfo(BaseModel):
    id: str
    scm: str = "github"
    clone_url: str
    default_branch: str = "main"
    ecosystem: str


class PatchRequestedMsg(_BaseMsg):
    repo_patch_id: str
    repo: RepoInfo
    target_branch: str
    plan_id: str                # fetch RepoPlan from Postgres
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)


class PatchCompletedMsg(_BaseResult):
    repo_patch_id: str
    repo_id: str
    branch: str
    commit_sha: str
    files_changed: list[str] = Field(default_factory=list)
    patch_summary: str = ""
    sandbox_log_url: str = ""


class PatchFailedMsg(_BaseResult):
    repo_patch_id: str
    repo_id: str
    error: _ErrorDetail
    sandbox_log_url: str = ""


# ── Validator ─────────────────────────────────────────────────────

class ValidationRequestedMsg(_BaseMsg):
    repo_patch_id: str
    repo: RepoInfo
    branch: str
    commit_sha: str
    cve_id: str
    plan_id: str                # fetch TestStrategy from RepoPlan
    sandbox: SandboxConfig = Field(default_factory=SandboxConfig)


class ValidationSummary(BaseModel):
    build_passed: bool = False
    unit_tests_passed: bool = False
    unit_tests_total: int = 0
    unit_tests_failed: int = 0
    integration_tests_passed: bool | None = None
    security_scan_clean: bool = False
    cve_resolved: bool = False
    duration_seconds: int = 0


class ValidationPassedMsg(_BaseResult):
    repo_patch_id: str
    repo_id: str
    evidence_bundle_id: str
    summary: ValidationSummary


class ValidationFailedMsg(_BaseResult):
    repo_patch_id: str
    repo_id: str
    failure_stage: str          # "build" | "unit_tests" | "integration_tests" | "security_scan"
    error: _ErrorDetail
    evidence_bundle_id: str = ""


# ── Git/PR Service ────────────────────────────────────────────────

class VulnFixed(BaseModel):
    cve_id: str
    severity: str
    cvss: float
    description: str
    fixed_version: str


class PrContent(BaseModel):
    title: str
    vulnerabilities_fixed: list[VulnFixed]
    files_changed: list[str]
    change_summary: str
    evidence_bundle_id: str
    validation_summary: ValidationSummary
    risk_assessment: str = "low"
    campaign_url: str = ""
    reviewer_checklist: list[str] = Field(default_factory=list)


class PrRequestedMsg(_BaseMsg):
    repo_patch_id: str
    repo: RepoInfo
    branch: str
    commit_sha: str
    pr_content: PrContent
    assigned_reviewers: list[str] = Field(default_factory=list)
    labels: list[str] = Field(default_factory=list)
    draft: bool = False


class PrCreatedMsg(_BaseResult):
    repo_patch_id: str
    repo_id: str
    pr_id: str
    pr_url: str


# ── Scan Pipeline ─────────────────────────────────────────────────

class ScanJobMsg(BaseModel):
    scan_id: str
    repo_url: str
    branch: str = "main"
    scanner: str              # "trivy" | "snyk"
    submitted_by: str = ""


class ScanCompletedMsg(BaseModel):
    scan_id: str
    vulns_found: int
    campaigns_created: int
    campaigns: list[dict] = Field(default_factory=list)


class ScanFailedMsg(BaseModel):
    scan_id: str
    error: str


# ── Git/PR Service ────────────────────────────────────────────────

class PrMergedMsg(BaseModel):
    campaign_id: str
    repo_patch_id: str
    repo_id: str
    pr_id: str
    pr_url: str
    merged_by: str
    merge_commit_sha: str
    correlation_id: str = ""


class PrClosedMsg(BaseModel):
    campaign_id: str
    repo_patch_id: str
    repo_id: str
    pr_id: str
    closed_by: str
    reason: str = ""
    correlation_id: str = ""
