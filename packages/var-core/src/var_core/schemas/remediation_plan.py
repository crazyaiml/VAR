from datetime import datetime
from pydantic import BaseModel, Field


class PlanChange(BaseModel):
    type: str                   # "dep_bump" | "source_patch" | "config" | "dockerfile"
    file: str
    description: str
    from_value: str = ""        # e.g. old version
    to_value: str = ""          # e.g. new version
    diff_preview: str = ""      # unified diff snippet
    automated: bool = True


class PolicyChecks(BaseModel):
    no_business_logic_change: bool = True
    within_version_constraint: bool = True
    passes_org_coding_standards: bool = True
    flags: list[str] = Field(default_factory=list)


class TestStrategy(BaseModel):
    run_unit_tests: bool = True
    run_integration_tests: bool = False
    run_security_scan: bool = True
    specific_test_targets: list[str] = Field(default_factory=list)
    expected_scan_result: str = ""


class RepoPlan(BaseModel):
    repo_id: str
    layer: int
    fix_strategy: str           # "patch_source" | "bump_dep" | "patch_source+bump_dep"
    rationale: str
    estimated_effort: str = "low"
    risk_level: str = "low"
    confidence: float = 0.0     # 0.0–1.0 LLM confidence
    requires_human_review: bool = False
    default_branch: str = "main"

    changes: list[PlanChange] = Field(default_factory=list)
    test_strategy: TestStrategy = Field(default_factory=TestStrategy)
    policy_checks: PolicyChecks = Field(default_factory=PolicyChecks)


class PlanSummary(BaseModel):
    total_repos: int
    total_files_to_change: int
    estimated_risk: str = "low"
    confidence: float = 0.0
    requires_major_bump: bool = False
    requires_code_change: bool = False
    notes: str = ""


class RemediationPlan(BaseModel):
    id: str
    campaign_id: str
    status: str = "ready"       # "ready" | "approved" | "rejected"
    created_at: datetime = Field(default_factory=datetime.utcnow)

    summary: PlanSummary
    repo_plans: list[RepoPlan] = Field(default_factory=list)
