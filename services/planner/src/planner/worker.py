"""
Remediation Planner — worker process.
Fetches BlastRadiusReport, calls Claude per repo, assembles and persists RemediationPlan.
"""
import asyncio
import logging
import uuid
from base64 import b64decode
from datetime import datetime

import httpx
from sqlalchemy import select

from var_core.queue.streams import streams
from var_core.schemas.queue_messages import PlanRequestedMsg, PlanCompletedMsg, PlanFailedMsg
from var_core.schemas.remediation_plan import (
    RemediationPlan, RepoPlan, PlanChange, TestStrategy, PolicyChecks, PlanSummary,
)
from var_core.db.session import AsyncSessionLocal
from var_core.db.models import BlastRadiusReportModel, RemediationPlanModel
from var_core.config import settings

from planner.llm.claude_client import claude

logger = logging.getLogger(__name__)
CONSUMER_GROUP = "cg-planner"
CONSUMER_NAME  = "planner-1"

GITHUB_API = "https://api.github.com"
MANIFEST_FILES = ["package.json", "pom.xml", "requirements.txt", "go.mod", "Cargo.toml", "Dockerfile"]

# Ecosystem → canonical manifest filename(s) to prioritise
ECOSYSTEM_MANIFESTS: dict[str, list[str]] = {
    "npm":    ["package.json"],
    "pip":    ["requirements.txt", "pyproject.toml", "setup.py"],
    "maven":  ["pom.xml"],
    "go":     ["go.mod"],
    "cargo":  ["Cargo.toml"],
    "docker": ["Dockerfile"],
}


async def get_default_branch(client: httpx.AsyncClient, repo_id: str) -> str:
    """Return the repo's default branch name from GitHub API, falling back to 'main'."""
    from var_core.scm.github_auth import get_installation_token
    try:
        token_info = await get_installation_token()
        headers = {"Authorization": f"Bearer {token_info.token}", "Accept": "application/vnd.github+json"}
        r = await client.get(f"{GITHUB_API}/repos/{repo_id}", headers=headers)
        if r.status_code == 200:
            return r.json().get("default_branch", "main")
    except Exception:
        pass
    return "main"


async def fetch_file(client: httpx.AsyncClient, repo_id: str, path: str, branch: str) -> str | None:
    from var_core.scm.github_auth import get_installation_token
    token_info = await get_installation_token()
    headers = {"Authorization": f"Bearer {token_info.token}", "Accept": "application/vnd.github+json"}
    r = await client.get(f"{GITHUB_API}/repos/{repo_id}/contents/{path}", params={"ref": branch}, headers=headers)
    if r.status_code != 200:
        return None
    data = r.json()
    return b64decode(data["content"]).decode("utf-8", errors="replace") if data.get("encoding") == "base64" else None


async def find_manifest(
    client: httpx.AsyncClient,
    repo_id: str,
    branch: str,
    ecosystem: str,
    pkg_name: str,
) -> tuple[str, str]:
    """
    Return (path, content) for the manifest that contains pkg_name.
    Tries ecosystem-preferred files at root first, then searches the whole repo tree.
    Falls back to any manifest if the package isn't explicitly found in a file.
    """
    from var_core.scm.github_auth import get_installation_token

    preferred = ECOSYSTEM_MANIFESTS.get(ecosystem.lower(), [])
    ordered = [*preferred, *(f for f in MANIFEST_FILES if f not in preferred)]

    # 1. Root-level search (fast path)
    first_found_path, first_found_content = "", ""
    for fname in ordered:
        content = await fetch_file(client, repo_id, fname, branch)
        if content:
            if not first_found_path:
                first_found_path, first_found_content = fname, content
            if pkg_name and pkg_name.lower() in content.lower():
                return fname, content

    # 2. Full-tree search — find all ecosystem-preferred manifest files in subdirectories
    if preferred:
        try:
            token_info = await get_installation_token()
            headers = {"Authorization": f"Bearer {token_info.token}", "Accept": "application/vnd.github+json"}
            r = await client.get(
                f"{GITHUB_API}/repos/{repo_id}/git/trees/{branch}",
                params={"recursive": "1"},
                headers=headers,
            )
            if r.status_code == 200:
                tree = r.json().get("tree", [])
                for target in preferred:
                    candidates = sorted(
                        [item["path"] for item in tree
                         if item.get("type") == "blob" and
                         (item["path"] == target or item["path"].endswith("/" + target))],
                        key=lambda p: p.count("/"),  # shallower first
                    )
                    for path in candidates:
                        content = await fetch_file(client, repo_id, path, branch)
                        if content and pkg_name and pkg_name.lower() in content.lower():
                            logger.info("Found %s containing %s at %s", target, pkg_name, path)
                            return path, content
        except Exception as e:
            logger.warning("Tree search failed for %s: %s", repo_id, e)

    # 3. Best-effort fallback: return whatever we found first
    return first_found_path, first_found_content


async def build_repo_plan(
    client: httpx.AsyncClient,
    repo: dict,              # AffectedRepo dict
    brr: dict,               # BlastRadiusReport dict
    org_policy: dict,
    ecosystem: str = "",
    pkg_name: str = "",
) -> RepoPlan | None:
    repo_id = repo["repo_id"]
    fix_action = repo.get("fix_action", "bump_dep")

    # Detect actual default branch first
    default_branch = await get_default_branch(client, repo_id)

    # Fetch the manifest most likely to contain the vulnerable package
    manifest_path, manifest_content = await find_manifest(
        client, repo_id, default_branch, ecosystem, pkg_name
    )

    # For source patches, fetch affected source files (skip for dep bumps)
    source_files: dict[str, str] = {}
    if "patch" in fix_action:
        # TODO: use tree-sitter call-site analysis to identify specific files
        pass

    cve_details = (
        f"CVE: {brr.get('cve_id', 'unknown')}\n"
        f"Vulnerable package: {brr.get('vulnerable_package', '')}\n"
        f"Fixed version: {brr.get('fixed_version', '')}\n"
        f"Fix type: {brr.get('fix_type', '')}\n"
        f"Ecosystem: {ecosystem or 'unknown'}\n"
        f"Manifest file: {manifest_path or 'not found'}"
    )

    try:
        raw = await claude.generate_repo_plan(
            repo_id=repo_id,
            ecosystem=ecosystem or repo.get("tier", "standard"),
            fix_action=fix_action,
            current_version=repo.get("current_version", ""),
            target_version=repo.get("target_version", ""),
            manifest_content=manifest_content or "(manifest not found)",
            manifest_path=manifest_path or "",
            source_files=source_files,
            cve_details=cve_details,
            org_policy=org_policy,
        )
    except Exception as e:
        logger.warning("Claude failed for %s: %s — generating fallback dep_bump plan", repo_id, e)
        raw = _fallback_dep_bump_plan(repo)

    # Map Claude output → RepoPlan
    changes = [
        PlanChange(
            type=c.get("type", "dep_bump"),
            file=c.get("file", ""),
            description=c.get("description", ""),
            from_value=c.get("from_value", ""),
            to_value=c.get("to_value", ""),
            diff_preview=c.get("diff_preview", ""),
            automated=c.get("automated", True),
        )
        for c in raw.get("changes", [])
    ]

    ts = raw.get("test_strategy", {})
    test_strategy = TestStrategy(
        run_unit_tests=ts.get("run_unit_tests", True),
        run_integration_tests=ts.get("run_integration_tests", False),
        run_security_scan=ts.get("run_security_scan", True),
        specific_test_targets=ts.get("specific_test_targets", []),
        expected_scan_result=ts.get("expected_scan_result", ""),
    )

    confidence = float(raw.get("confidence", 0.8))
    flags = raw.get("policy_flags", [])
    requires_human = raw.get("requires_human_review", False) or confidence < 0.7 or bool(flags)

    return RepoPlan(
        repo_id=repo_id,
        layer=repo.get("hop_distance", 0),
        fix_strategy=raw.get("fix_strategy", "bump_dep"),
        rationale=raw.get("rationale", ""),
        estimated_effort=raw.get("estimated_effort", "low"),
        risk_level=raw.get("risk_level", "low"),
        confidence=confidence,
        requires_human_review=requires_human,
        default_branch=default_branch,
        changes=changes,
        test_strategy=test_strategy,
        policy_checks=PolicyChecks(flags=flags),
    )


def _fallback_dep_bump_plan(repo: dict) -> dict:
    """Minimal safe plan when LLM fails — dep bump only."""
    return {
        "fix_strategy": "bump_dep",
        "rationale": "Automatic dep version bump to fixed version.",
        "estimated_effort": "low",
        "risk_level": "low",
        "confidence": 0.75,
        "requires_human_review": False,
        "changes": [{
            "type": "dep_bump",
            "file": "manifest",
            "description": f"Bump dependency to {repo.get('target_version', 'latest')}",
            "from_value": repo.get("current_version", ""),
            "to_value": repo.get("target_version", ""),
            "automated": True,
        }],
        "test_strategy": {
            "run_unit_tests": True,
            "run_integration_tests": False,
            "run_security_scan": True,
        },
        "policy_flags": [],
    }


async def handle_plan_requested(payload: dict) -> None:
    msg = PlanRequestedMsg(**payload)

    try:
        # Fetch BlastRadiusReport and campaign (for ecosystem) from Postgres
        from var_core.db.models import CampaignModel
        async with AsyncSessionLocal() as db:
            result = await db.execute(
                select(BlastRadiusReportModel).where(BlastRadiusReportModel.id == msg.brr_id)
            )
            brr_model = result.scalar_one_or_none()
            camp_result = await db.execute(
                select(CampaignModel).where(CampaignModel.id == msg.campaign_id)
            )
            campaign = camp_result.scalar_one_or_none()

        if not brr_model:
            raise ValueError(f"BlastRadiusReport {msg.brr_id} not found")

        brr = brr_model.report
        org_policy = msg.org_policy

        # Extract ecosystem and package name from campaign for manifest-aware searching
        affected_pkg = (campaign.affected_package or {}) if campaign else {}
        ecosystem = affected_pkg.get("ecosystem", "")
        pkg_name  = affected_pkg.get("name", "")

        # Generate plan per affected repo in parallel (max 5 concurrent LLM calls)
        sem = asyncio.Semaphore(5)

        async def bounded_plan(client, repo):
            async with sem:
                return await build_repo_plan(client, repo, brr, org_policy, ecosystem, pkg_name)

        async with httpx.AsyncClient(timeout=60) as client:
            repo_plans = await asyncio.gather(*[
                bounded_plan(client, r)
                for r in brr.get("affected_repos", [])
            ])

        valid_plans = [p for p in repo_plans if p is not None]
        total_files = sum(len(p.changes) for p in valid_plans)
        max_confidence = min((p.confidence for p in valid_plans), default=0.0)

        summary = PlanSummary(
            total_repos=len(valid_plans),
            total_files_to_change=total_files,
            estimated_risk="high" if any(p.risk_level == "high" for p in valid_plans) else
                           "medium" if any(p.risk_level == "medium" for p in valid_plans) else "low",
            confidence=max_confidence,
            requires_major_bump=brr.get("fix_type") == "major_bump",
            requires_code_change=any(
                any(c.type == "source_patch" for c in p.changes) for p in valid_plans
            ),
            notes=f"Auto-generated plan for {len(valid_plans)} repos.",
        )

        plan = RemediationPlan(
            id=f"plan-{uuid.uuid4()}",
            campaign_id=msg.campaign_id,
            status="ready",
            created_at=datetime.utcnow(),
            summary=summary,
            repo_plans=valid_plans,
        )

        # Persist
        async with AsyncSessionLocal() as db:
            db.add(RemediationPlanModel(
                id=plan.id,
                campaign_id=msg.campaign_id,
                status="ready",
                plan=plan.model_dump(mode="json"),
                created_at=datetime.utcnow(),
            ))
            await db.commit()

        await streams.publish("planner.results", "PLAN_COMPLETED",
                              PlanCompletedMsg(job_id=msg.job_id, campaign_id=msg.campaign_id,
                                               plan_id=plan.id, correlation_id=msg.correlation_id))
        logger.info("Plan completed for campaign %s: %d repo plans", msg.campaign_id, len(valid_plans))

    except Exception as e:
        logger.exception("Planning failed for campaign %s", msg.campaign_id)
        await streams.publish("planner.results", "PLAN_FAILED",
                              PlanFailedMsg(job_id=msg.job_id, campaign_id=msg.campaign_id,
                                            error={"code": "LLM_ERROR", "message": str(e), "details": {}},
                                            correlation_id=msg.correlation_id))


async def main() -> None:
    logging.basicConfig(level=settings.log_level)
    await streams.connect()
    await streams.ensure_consumer_group("planner.jobs", CONSUMER_GROUP)
    logger.info("Remediation Planner started (model: claude-opus-4-8)")

    while True:
        try:
            async for msg_id, event, payload in streams.consume(
                "planner.jobs", CONSUMER_GROUP, CONSUMER_NAME
            ):
                if event == "PLAN_REQUESTED":
                    await handle_plan_requested(payload)
                await streams.ack("planner.jobs", CONSUMER_GROUP, msg_id)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Worker error — retrying in 5s")
            await asyncio.sleep(5)

    await streams.close()


if __name__ == "__main__":
    asyncio.run(main())
