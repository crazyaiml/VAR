from enum import StrEnum
from datetime import datetime
from pydantic import BaseModel, Field


class RepoRole(StrEnum):
    SOURCE = "source"        # the repo that contains/publishes the vulnerable package
    CONSUMER = "consumer"    # direct dependent (hop 1)
    TRANSITIVE = "transitive"  # indirect dependent (hop 2+)


class ConsumerStatus(StrEnum):
    SAFE = "safe"             # dep bump is sufficient, no API breakage
    BREAKING = "breaking"     # fix changes API — consumer needs code changes too
    MAJOR_BUMP = "major_bump"  # version jump crosses major boundary
    NA = "n/a"


class AffectedRepo(BaseModel):
    repo_id: str                         # e.g. "bank-org/payment-service"
    role: RepoRole
    hop_distance: int                    # 0 = source, 1 = direct consumer, etc.
    fix_action: str                      # "patch_code" | "bump_dep" | "patch_code+bump_dep"
    current_version: str | None = None
    target_version: str | None = None
    consumer_status: ConsumerStatus = ConsumerStatus.NA
    blocked_by: list[str] = Field(default_factory=list)  # repo_ids that must merge first
    team_owner: str = ""
    tier: str = "standard"              # "critical" | "high" | "standard"
    sla_hours: int = 72
    estimated_effort: str = "low"       # "low" | "medium" | "high"
    breaking_call_sites: list[str] = Field(default_factory=list)  # file:line references


class BlastRadiusFlags(BaseModel):
    has_cycles: bool = False
    has_breaking_consumers: bool = False
    has_major_bumps: bool = False
    requires_human_approval: bool = False
    total_affected_repos: int = 0
    estimated_total_effort: str = "low"


class BlastRadiusReport(BaseModel):
    brr_id: str
    campaign_id: str
    cve_id: str
    vulnerable_package: str             # "name@version"
    fixed_version: str | None
    fix_type: str
    breaking_fix: bool = False
    analysis_timestamp: datetime = Field(default_factory=datetime.utcnow)

    affected_repos: list[AffectedRepo] = Field(default_factory=list)
    # Layered merge order: [[layer-0 repos], [layer-1 repos], ...]
    merge_order: list[list[str]] = Field(default_factory=list)
    flags: BlastRadiusFlags = Field(default_factory=BlastRadiusFlags)
