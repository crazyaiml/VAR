"""
Graph traversal algorithms for blast radius analysis.
All logic operates on data fetched from Neo4j — no direct DB calls here.
"""
from collections import defaultdict, deque
from dataclasses import dataclass, field

from var_core.schemas.blast_radius import (
    AffectedRepo, BlastRadiusFlags, BlastRadiusReport,
    RepoRole, ConsumerStatus,
)


@dataclass
class RepoNode:
    repo_id: str
    hop_distance: int
    role: RepoRole
    team_owner: str = ""
    tier: str = "standard"
    current_version: str = ""
    target_version: str = ""
    consumer_status: ConsumerStatus = ConsumerStatus.SAFE


def topological_layers(repo_ids: list[str], edges: list[dict]) -> list[list[str]]:
    """
    Kahn's algorithm → layered topological sort.
    edges: [{"dependent": repo_A, "dependency": repo_B}]
    repo_B must be fixed before repo_A.
    Returns [[layer0], [layer1], ...] where layer0 has no dependencies.
    """
    in_degree: dict[str, int] = {r: 0 for r in repo_ids}
    dependents: dict[str, list[str]] = defaultdict(list)

    for edge in edges:
        dep_on = edge["dependency"]   # must be fixed first
        dependent = edge["dependent"]  # fixed after
        if dep_on in in_degree and dependent in in_degree:
            in_degree[dependent] += 1
            dependents[dep_on].append(dependent)

    queue: deque[str] = deque(r for r, deg in in_degree.items() if deg == 0)
    layers: list[list[str]] = []

    while queue:
        layer = list(queue)
        layers.append(layer)
        queue.clear()
        for repo in layer:
            for dependent in dependents[repo]:
                in_degree[dependent] -= 1
                if in_degree[dependent] == 0:
                    queue.append(dependent)

    # If nodes remain with in_degree > 0, there's a cycle — add them at the end
    remaining = [r for r, d in in_degree.items() if d > 0]
    if remaining:
        layers.append(remaining)

    return layers


def build_blast_radius_report(
    *,
    brr_id: str,
    campaign_id: str,
    cve_id: str,
    vulnerable_package: str,
    fixed_version: str | None,
    fix_type: str,
    breaking_fix: bool,
    source_repo: dict | None,
    consumer_rows: list[dict],
    inter_repo_edges: list[dict],
    cycle_repos: list[str],
    org_policy: dict,
) -> BlastRadiusReport:
    """
    Assembles the full BlastRadiusReport from raw Neo4j query results.
    """
    from datetime import datetime

    SLA_HOURS = {"critical": 8, "high": 48, "standard": 72}
    MAX_FILES = org_policy.get("max_files_per_repo", 20)

    affected: list[AffectedRepo] = []
    all_repo_ids: list[str] = []

    # Source repo (hop 0)
    if source_repo:
        src_id = source_repo["id"]
        all_repo_ids.append(src_id)
        affected.append(AffectedRepo(
            repo_id=src_id,
            role=RepoRole.SOURCE,
            hop_distance=0,
            fix_action="patch_code" if fix_type == "source_patch" else "release_new_version",
            team_owner=source_repo.get("team_owner", ""),
            tier=source_repo.get("tier", "standard"),
            sla_hours=SLA_HOURS.get(source_repo.get("tier", "standard"), 72),
            estimated_effort="medium",
            consumer_status=ConsumerStatus.NA,
        ))

    # Consumer repos (hop 1+)
    for row in consumer_rows:
        rid = row["repo_id"]
        if rid in all_repo_ids:
            continue
        all_repo_ids.append(rid)
        hop = int(row.get("hop_distance", 1))
        tier = row.get("tier", "standard")
        affected.append(AffectedRepo(
            repo_id=rid,
            role=RepoRole.CONSUMER if hop == 1 else RepoRole.TRANSITIVE,
            hop_distance=hop,
            fix_action="bump_dep",
            current_version="",       # filled in by crawler when possible
            target_version=fixed_version or "",
            consumer_status=ConsumerStatus.BREAKING if breaking_fix else ConsumerStatus.SAFE,
            team_owner=row.get("team_owner", ""),
            tier=tier,
            sla_hours=SLA_HOURS.get(tier, 72),
            estimated_effort="low",
        ))

    # Build blocked_by from inter-repo edges
    dependency_map: dict[str, list[str]] = defaultdict(list)
    for edge in inter_repo_edges:
        # dependent must wait for dependency
        dependency_map[edge["dependent"]].append(edge["dependency"])

    for repo in affected:
        repo.blocked_by = dependency_map.get(repo.repo_id, [])

    # Topological sort → merge order
    merge_order = topological_layers(all_repo_ids, inter_repo_edges)

    # Flags
    flags = BlastRadiusFlags(
        has_cycles=len(cycle_repos) > 0,
        has_breaking_consumers=breaking_fix and any(
            r.role != RepoRole.SOURCE for r in affected
        ),
        has_major_bumps=fix_type == "major_bump",
        requires_human_approval=breaking_fix or fix_type == "major_bump" or len(affected) > 10,
        total_affected_repos=len(affected),
        estimated_total_effort="high" if len(affected) > 5 else "medium" if len(affected) > 1 else "low",
    )

    return BlastRadiusReport(
        brr_id=brr_id,
        campaign_id=campaign_id,
        cve_id=cve_id,
        vulnerable_package=vulnerable_package,
        fixed_version=fixed_version,
        fix_type=fix_type,
        breaking_fix=breaking_fix,
        analysis_timestamp=datetime.utcnow(),
        affected_repos=affected,
        merge_order=merge_order,
        flags=flags,
    )
