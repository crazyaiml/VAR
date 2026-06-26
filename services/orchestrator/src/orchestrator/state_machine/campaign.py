"""
Campaign state machine — all valid transitions and their side effects.
The Orchestrator calls transition() after every agent result event or human action.
"""
import logging
import uuid
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, update

from var_core.db.models import CampaignModel, AuditEventModel, RepoPatchModel, RemediationPlanModel, BlastRadiusReportModel
from var_core.schemas.campaign import CampaignStatus, SLATier, RepoPatchStatus
from var_core.queue.streams import streams
from var_core.schemas.queue_messages import (
    BlastRadiusRequestedMsg, PlanRequestedMsg,
    PatchRequestedMsg, PatchCompletedMsg,
    ValidationRequestedMsg,
    PrRequestedMsg, PrContent, VulnFixed, ValidationSummary,
    RepoInfo, SandboxConfig,
)

logger = logging.getLogger(__name__)

# SLA hours per tier per gate
SLA_HOURS: dict[SLATier, dict[str, int]] = {
    SLATier.CRITICAL: {"scope": 4,  "plan": 8,   "pr": 8},
    SLATier.HIGH:     {"scope": 24, "plan": 48,  "pr": 48},
    SLATier.MEDIUM:   {"scope": 72, "plan": 168, "pr": 168},
    SLATier.LOW:      {"scope": 72, "plan": 720, "pr": 720},
}


async def transition(
    campaign_id: str,
    new_status: CampaignStatus,
    db: AsyncSession,
    actor: str = "system",
    data: dict | None = None,
) -> None:
    """Advance a campaign to new_status and record the audit event."""
    from orchestrator.services.notifications import on_transition

    now = datetime.utcnow()
    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one()

    await db.execute(
        update(CampaignModel)
        .where(CampaignModel.id == campaign_id)
        .values(status=new_status.value, updated_at=now)
    )
    await _append_audit(campaign_id, new_status.value, actor, data or {}, db)
    await db.commit()
    logger.info("Campaign %s → %s (actor=%s)", campaign_id, new_status.value, actor)

    # Notify async — failures must not roll back the state change
    try:
        await on_transition(
            campaign_id=campaign_id,
            new_status=new_status.value,
            actor=actor,
            cve_id=campaign.cve_id,
            cvss_score=campaign.cvss_score or 0.0,
            db=db,
            extra=data,
        )
    except Exception:
        logger.warning("Notification dispatch failed for %s → %s", campaign_id, new_status.value)


async def start_analysis(campaign_id: str, db: AsyncSession) -> None:
    """DISCOVERED → ANALYZING: dispatch blast radius job."""
    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one()

    await transition(campaign_id, CampaignStatus.ANALYZING, db)

    msg = BlastRadiusRequestedMsg(
        job_id=f"brr-{campaign_id}",
        campaign_id=campaign_id,
        vulnerable_package=campaign.affected_package,  # type: ignore[arg-type]
        org_scope=campaign.org_scope or "",
        correlation_id=campaign_id,
    )
    await streams.publish("dep_graph.jobs", "BLAST_RADIUS_REQUESTED", msg)


async def on_blast_radius_completed(campaign_id: str, brr_id: str, flags: dict, db: AsyncSession) -> None:
    """ANALYZING → AWAITING_SCOPE."""
    await db.execute(
        update(CampaignModel)
        .where(CampaignModel.id == campaign_id)
        .values(blast_radius_report_id=brr_id)
    )
    await transition(campaign_id, CampaignStatus.AWAITING_SCOPE, db, data={"brr_id": brr_id, "flags": flags})

    # Dispatch HIL scope approval notification (non-blocking — must not affect state machine)
    from orchestrator.services.notifications import dispatch_scope_approval_request
    campaign_row = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = campaign_row.scalar_one()
    brr_row = await db.execute(
        select(BlastRadiusReportModel).where(BlastRadiusReportModel.id == brr_id)
    )
    brr_model = brr_row.scalar_one_or_none()
    if brr_model:
        try:
            await dispatch_scope_approval_request(
                campaign_id=campaign_id,
                cve_id=campaign.cve_id,
                cvss=campaign.cvss_score or 0.0,
                brr=brr_model.report,
            )
        except Exception as e:
            logger.warning("Scope approval notification failed for campaign %s: %s", campaign_id, e)


async def on_scope_approved(
    campaign_id: str, actor: str, excluded_repos: list[str], db: AsyncSession
) -> None:
    """AWAITING_SCOPE → PLANNING."""
    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one()

    await transition(
        campaign_id, CampaignStatus.PLANNING, db, actor=actor,
        data={"excluded_repos": excluded_repos}
    )

    # Fetch org policy (single row, id=1)
    from var_core.db.models import OrgPolicyModel
    policy_result = await db.execute(select(OrgPolicyModel).where(OrgPolicyModel.id == 1))
    policy_row = policy_result.scalar_one_or_none()
    org_policy = policy_row.policy if policy_row else {}

    msg = PlanRequestedMsg(
        job_id=f"plan-{campaign_id}",
        campaign_id=campaign_id,
        brr_id=campaign.blast_radius_report_id or "",
        org_policy=org_policy,
        excluded_repos=excluded_repos,
        correlation_id=campaign_id,
    )
    await streams.publish("planner.jobs", "PLAN_REQUESTED", msg)


async def on_plan_completed(campaign_id: str, plan_id: str, db: AsyncSession) -> None:
    """PLANNING → AWAITING_PLAN: persist plan and create RepoPatchModel stubs."""
    await db.execute(
        update(CampaignModel)
        .where(CampaignModel.id == campaign_id)
        .values(remediation_plan_id=plan_id)
    )

    # Create PENDING RepoPatchModel rows from the plan so _dispatch_layer can find them
    plan_result = await db.execute(
        select(RemediationPlanModel).where(RemediationPlanModel.id == plan_id)
    )
    plan_model = plan_result.scalar_one_or_none()
    if plan_model:
        for repo_plan in plan_model.plan.get("repo_plans", []):
            repo_id = repo_plan.get("repo_id", "")
            layer = repo_plan.get("layer", 0)
            db.add(RepoPatchModel(
                id=str(uuid.uuid4()),
                campaign_id=campaign_id,
                repo_id=repo_id,
                layer=layer,
                status=RepoPatchStatus.PENDING.value,
                scm="github",
                ecosystem=repo_plan.get("ecosystem", "unknown"),
                default_branch=repo_plan.get("default_branch", "main"),
                created_at=datetime.utcnow(),
            ))

    await transition(campaign_id, CampaignStatus.AWAITING_PLAN, db, data={"plan_id": plan_id})

    # Dispatch HIL plan approval notification (non-blocking — must not affect state machine)
    from orchestrator.services.notifications import dispatch_plan_approval_request
    campaign_row = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = campaign_row.scalar_one()
    if plan_model:
        try:
            await dispatch_plan_approval_request(
                campaign_id=campaign_id,
                cve_id=campaign.cve_id,
                cvss=campaign.cvss_score or 0.0,
                plan=plan_model.plan,
            )
        except Exception as e:
            logger.warning("Plan approval notification failed for campaign %s: %s", campaign_id, e)


async def on_plan_approved(campaign_id: str, actor: str, db: AsyncSession) -> None:
    """AWAITING_PLAN → IN_PROGRESS: dispatch patch jobs for the first (lowest) layer."""
    await transition(campaign_id, CampaignStatus.IN_PROGRESS, db, actor=actor)

    # Find minimum layer from existing patch stubs (hop_distance can start at 1)
    patches_q = await db.execute(
        select(RepoPatchModel).where(RepoPatchModel.campaign_id == campaign_id)
    )
    all_patches = patches_q.scalars().all()
    first_layer = min((p.layer for p in all_patches), default=0)

    # Set current_layer so on_patch_completed can filter correctly
    await db.execute(
        update(CampaignModel)
        .where(CampaignModel.id == campaign_id)
        .values(current_layer=first_layer)
    )
    await db.commit()

    await _dispatch_layer(campaign_id, layer=first_layer, db=db)


async def on_patch_completed(campaign_id: str, repo_patch_id: str, db: AsyncSession) -> None:
    """Check if all patches in current layer are done → VALIDATING."""
    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one()

    patches = await db.execute(
        select(RepoPatchModel).where(
            RepoPatchModel.campaign_id == campaign_id,
            RepoPatchModel.layer == campaign.current_layer,
        )
    )
    layer_patches = patches.scalars().all()
    all_done = all(p.status == RepoPatchStatus.TESTING.value for p in layer_patches)

    if all_done:
        await transition(campaign_id, CampaignStatus.VALIDATING, db)
        for patch in layer_patches:
            msg = ValidationRequestedMsg(
                job_id=f"val-{patch.id}",
                campaign_id=campaign_id,
                repo_patch_id=patch.id,
                repo=RepoInfo(
                    id=patch.repo_id,
                    scm=patch.scm or "github",
                    clone_url=f"https://github.com/{patch.repo_id}.git",
                    default_branch=patch.default_branch or "main",
                    ecosystem=patch.ecosystem or "unknown",
                ),
                branch=patch.branch or "",
                commit_sha=patch.commit_sha or "",
                cve_id=campaign.cve_id,
                plan_id=campaign.remediation_plan_id or "",
                correlation_id=campaign_id,
            )
            await streams.publish("validator.jobs", "VALIDATION_REQUESTED", msg)


async def on_validation_passed(campaign_id: str, repo_patch_id: str, db: AsyncSession) -> None:
    """Mark patch as validated, then check if all in layer passed → PR_OPEN."""
    # Mark the specific patch as build+scan passed
    await db.execute(
        update(RepoPatchModel)
        .where(RepoPatchModel.id == repo_patch_id)
        .values(build_passed=True, scan_clean=True)
    )
    await db.commit()

    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one()

    patches = await db.execute(
        select(RepoPatchModel).where(
            RepoPatchModel.campaign_id == campaign_id,
            RepoPatchModel.layer == campaign.current_layer,
        )
    )
    layer_patches = patches.scalars().all()
    all_passed = all(p.build_passed and p.scan_clean for p in layer_patches)

    if all_passed:
        await transition(campaign_id, CampaignStatus.PR_OPEN, db)
        for patch in layer_patches:
            msg = PrRequestedMsg(
                job_id=f"pr-{patch.id}",
                campaign_id=campaign_id,
                repo_patch_id=patch.id,
                repo=RepoInfo(
                    id=patch.repo_id,
                    scm=patch.scm or "github",
                    clone_url=f"https://github.com/{patch.repo_id}.git",
                    default_branch=patch.default_branch or "main",
                    ecosystem=patch.ecosystem or "unknown",
                ),
                branch=patch.branch or "",
                commit_sha=patch.commit_sha or "",
                pr_content=PrContent(
                    title=f"fix(security): remediate {campaign.cve_id}",
                    vulnerabilities_fixed=[
                        VulnFixed(
                            cve_id=campaign.cve_id,
                            severity=campaign.sla_tier.upper(),
                            cvss=campaign.cvss_score or 0.0,
                            description=f"Automated remediation for {campaign.cve_id}",
                            fixed_version=_fixed_version(campaign),
                        )
                    ],
                    files_changed=patch.files_changed or [],
                    change_summary=patch.patch_summary or "",
                    evidence_bundle_id=patch.evidence_bundle_id or "",
                    validation_summary=ValidationSummary(
                        build_passed=patch.build_passed or False,
                        security_scan_clean=patch.scan_clean or False,
                        cve_resolved=patch.scan_clean or False,
                    ),
                    risk_assessment=campaign.sla_tier,
                    campaign_url=f"/api/v1/campaigns/{campaign_id}",
                ),
                correlation_id=campaign_id,
            )
            await streams.publish("pr.jobs", "PR_REQUESTED", msg)


async def on_pr_merged(campaign_id: str, repo_patch_id: str, db: AsyncSession) -> None:
    """Check if final layer → RESOLVED, else advance to next layer → IN_PROGRESS."""
    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one()

    max_layer = len(campaign.merge_order) - 1
    if campaign.current_layer >= max_layer:
        await transition(campaign_id, CampaignStatus.RESOLVED, db)
    else:
        next_layer = campaign.current_layer + 1
        await db.execute(
            update(CampaignModel)
            .where(CampaignModel.id == campaign_id)
            .values(current_layer=next_layer)
        )
        await transition(campaign_id, CampaignStatus.IN_PROGRESS, db)
        await _dispatch_layer(campaign_id, layer=next_layer, db=db)


async def _dispatch_layer(campaign_id: str, layer: int, db: AsyncSession) -> None:
    """Activate PENDING patches in the given layer → QUEUED and publish patch jobs."""
    campaign_result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = campaign_result.scalar_one()

    # Fetch the remediation plan to get per-repo changes
    plan_model = None
    if campaign.remediation_plan_id:
        pr = await db.execute(
            select(RemediationPlanModel).where(RemediationPlanModel.id == campaign.remediation_plan_id)
        )
        plan_model = pr.scalar_one_or_none()
    plan_data = plan_model.plan if plan_model else {}
    repo_plans = {rp["repo_id"]: rp for rp in plan_data.get("repo_plans", [])}

    patches = await db.execute(
        select(RepoPatchModel).where(
            RepoPatchModel.campaign_id == campaign_id,
            RepoPatchModel.layer == layer,
        )
    )
    for patch in patches.scalars().all():
        await db.execute(
            update(RepoPatchModel)
            .where(RepoPatchModel.id == patch.id)
            .values(status=RepoPatchStatus.QUEUED.value)
        )

        target_branch = f"var/fix/{campaign_id[:8]}/{patch.repo_id.replace('/', '_')}"

        msg = PatchRequestedMsg(
            job_id=f"patch-{patch.id}",
            campaign_id=campaign_id,
            repo_patch_id=patch.id,
            repo=RepoInfo(
                id=patch.repo_id,
                scm=patch.scm or "github",
                clone_url=f"https://github.com/{patch.repo_id}.git",  # auth injected by fix-agent
                default_branch=patch.default_branch or "main",
                ecosystem=patch.ecosystem or "unknown",
            ),
            target_branch=target_branch,
            plan_id=campaign.remediation_plan_id or "",
            correlation_id=campaign_id,
        )
        await streams.publish("fix.jobs", "PATCH_REQUESTED", msg)

    await db.commit()


async def _append_audit(
    campaign_id: str, event: str, actor: str, data: dict, db: AsyncSession
) -> None:
    db.add(AuditEventModel(
        id=str(uuid.uuid4()),
        campaign_id=campaign_id,
        ts=datetime.utcnow(),
        event=event,
        actor=actor,
        data=data,
    ))


def _fixed_version(campaign: CampaignModel) -> str:
    pkg = campaign.affected_package or {}
    return pkg.get("fixed_version", "latest")
