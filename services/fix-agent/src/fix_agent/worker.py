"""
Fix Agent — worker process.
Applies patches in an isolated sandbox, then publishes results.
"""
import asyncio
import logging
from datetime import datetime

from sqlalchemy import select, update

from var_core.queue.streams import streams
from var_core.schemas.queue_messages import (
    PatchRequestedMsg, PatchCompletedMsg, PatchFailedMsg,
)
from var_core.schemas.remediation_plan import RepoPlan
from var_core.db.session import AsyncSessionLocal
from var_core.db.models import RepoPatchModel, RemediationPlanModel
from var_core.schemas.campaign import RepoPatchStatus
from var_core.config import settings

from fix_agent.sandbox.executor import SandboxExecutor
from var_core.scm.github_auth import authed_clone_url

logger = logging.getLogger(__name__)
CONSUMER_GROUP = "cg-fix-agent"
CONSUMER_NAME  = "fix-agent-1"

PROTECTED_BRANCH_PREFIXES = ("main", "master", "release", "prod", "production", "develop")


def _assert_branch_safe(target_branch: str) -> None:
    lower = target_branch.lower()
    for prefix in PROTECTED_BRANCH_PREFIXES:
        if lower == prefix or lower.startswith(f"{prefix}/") or lower.startswith(f"{prefix}-"):
            raise RuntimeError(
                f"BRANCH_PROTECTION: refuse to push to protected branch '{target_branch}'"
            )


async def _fetch_changes(plan_id: str, repo_id: str) -> list[dict]:
    """Pull the list of PlanChange dicts for this repo from the RemediationPlan in Postgres."""
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(RemediationPlanModel).where(RemediationPlanModel.id == plan_id)
        )
        plan_model = result.scalar_one_or_none()

    if not plan_model:
        raise RuntimeError(f"RemediationPlan {plan_id} not found")

    for repo_plan in plan_model.plan.get("repo_plans", []):
        if repo_plan.get("repo_id") == repo_id:
            return repo_plan.get("changes", [])

    raise RuntimeError(f"No plan found for repo {repo_id} in plan {plan_id}")


async def handle_patch(payload: dict) -> None:
    msg = PatchRequestedMsg(**payload)

    # All repo metadata comes from msg.repo (RepoInfo)
    repo = msg.repo
    target_branch = msg.target_branch
    _assert_branch_safe(target_branch)

    # Fetch the planned changes from Postgres (not embedded in the queue message)
    changes = await _fetch_changes(msg.plan_id, repo.id)
    if not changes:
        logger.warning("No changes in plan for %s — skipping", repo.id)
        return

    # Inject GitHub App token into clone URL for private repo access
    clone_url = await authed_clone_url(repo.id, repo.scm)

    try:
        executor = SandboxExecutor()
        result = await executor.run_patch(
            clone_url=clone_url,
            default_branch=repo.default_branch,
            target_branch=target_branch,
            changes=changes,
            repo_id=repo.id,
            campaign_id=msg.campaign_id,
            cve_id=_extract_cve(msg),
        )

        async with AsyncSessionLocal() as db:
            await db.execute(
                update(RepoPatchModel)
                .where(RepoPatchModel.id == msg.repo_patch_id)
                .values(
                    status=RepoPatchStatus.TESTING.value,
                    branch=result["branch"],
                    commit_sha=result["commit_sha"],
                    files_changed=result["files_changed"],
                    patch_summary=result["patch_summary"],
                    patched_at=datetime.utcnow(),
                )
            )
            await db.commit()

        await streams.publish(
            "fix.results", "PATCH_COMPLETED",
            PatchCompletedMsg(
                job_id=msg.job_id,
                campaign_id=msg.campaign_id,
                repo_patch_id=msg.repo_patch_id,
                repo_id=repo.id,
                branch=result["branch"],
                commit_sha=result["commit_sha"],
                files_changed=result["files_changed"],
                patch_summary=result["patch_summary"],
                correlation_id=msg.correlation_id,
            ),
        )
        logger.info("Patch completed for %s branch=%s", repo.id, result["branch"])

    except Exception as e:
        logger.exception("Patch failed for %s", msg.repo_patch_id)
        async with AsyncSessionLocal() as db:
            await db.execute(
                update(RepoPatchModel)
                .where(RepoPatchModel.id == msg.repo_patch_id)
                .values(status=RepoPatchStatus.PATCH_FAILED.value)
            )
            await db.commit()

        await streams.publish(
            "fix.results", "PATCH_FAILED",
            PatchFailedMsg(
                job_id=msg.job_id,
                campaign_id=msg.campaign_id,
                repo_patch_id=msg.repo_patch_id,
                repo_id=repo.id,
                error={"code": "PATCH_ERROR", "message": str(e), "details": {}},
                correlation_id=msg.correlation_id,
            ),
        )


def _extract_cve(msg: PatchRequestedMsg) -> str:
    """Extract CVE ID from the campaign_id or correlation_id for commit message."""
    # campaign_id is a UUID; cve_id is stored in the DB — best effort from correlation
    return msg.correlation_id if msg.correlation_id.startswith("CVE-") else ""


async def main() -> None:
    logging.basicConfig(level=settings.log_level)
    await streams.connect()
    await streams.ensure_consumer_group("fix.jobs", CONSUMER_GROUP)
    logger.info("Fix Agent started")

    while True:
        try:
            async for msg_id, event, payload in streams.consume(
                "fix.jobs", CONSUMER_GROUP, CONSUMER_NAME
            ):
                if event == "PATCH_REQUESTED":
                    await handle_patch(payload)
                await streams.ack("fix.jobs", CONSUMER_GROUP, msg_id)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Worker error — retrying in 5s")
            await asyncio.sleep(5)

    await streams.close()


if __name__ == "__main__":
    asyncio.run(main())
