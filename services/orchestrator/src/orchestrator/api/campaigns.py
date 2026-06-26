import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from var_core.db.session import get_db
from var_core.db.models import CampaignModel, AuditEventModel
from var_core.schemas.campaign import CampaignStatus, SLATier, Campaign

router = APIRouter()


class VulnerablePackageInput(BaseModel):
    ecosystem: str
    name: str
    vulnerable_range: str = ""          # "<2.15.0" style — aliased to affected_versions
    affected_versions: str = ""         # alternative field name
    fixed_version: str | None = None
    fix_type: str = "dep_bump"           # FixType enum value: dep_bump | source_patch | config | major_bump | dockerfile | terraform | no_fix_available


class CreateCampaignRequest(BaseModel):
    cve_id: str
    vulnerable_package: VulnerablePackageInput
    cvss_score: float
    title: str = ""
    description: str = ""
    org_scope: str = "all"
    priority_override: str | None = None
    notes: str = ""


class ApproveScopeRequest(BaseModel):
    decision: str                       # "approved" | "modified" | "rejected"
    excluded_repos: list[str] = []
    reason: str = ""
    actor: str


class ApprovePlanRequest(BaseModel):
    decision: str                       # "approved" | "rejected"
    notes: str = ""
    actor: str


class UnblockRequest(BaseModel):
    action: str                         # "retry" | "replan" | "abandon"
    notes: str = ""
    actor: str


class AbandonRequest(BaseModel):
    reason: str
    notes: str = ""
    actor: str
    review_date: str | None = None


@router.post("", status_code=201)
async def create_campaign(body: CreateCampaignRequest, db: AsyncSession = Depends(get_db)):
    from var_core.db.models import VulnerabilityModel
    from var_core.schemas.vulnerability import VulnSeverity

    sla_tier = SLATier(body.priority_override) if body.priority_override else \
        Campaign.sla_tier_from_cvss(body.cvss_score)

    # Normalise package dict: map vulnerable_range → affected_versions
    pkg = body.vulnerable_package
    pkg_dict = {
        "ecosystem": pkg.ecosystem,
        "name": pkg.name,
        "affected_versions": pkg.affected_versions or pkg.vulnerable_range,
        "fixed_version": pkg.fixed_version,
        "fix_type": pkg.fix_type,
        "breaking_fix": False,
    }

    # Upsert vulnerability record (required by FK on campaigns.cve_id)
    existing_vuln = await db.get(VulnerabilityModel, body.cve_id)
    if not existing_vuln:
        severity = VulnSeverity.CRITICAL if body.cvss_score >= 9.0 else \
                   VulnSeverity.HIGH     if body.cvss_score >= 7.0 else \
                   VulnSeverity.MEDIUM   if body.cvss_score >= 4.0 else VulnSeverity.LOW
        db.add(VulnerabilityModel(
            id=body.cve_id,
            cvss_v3=body.cvss_score,
            cvss_vector="",
            severity=severity.value,
            title=body.cve_id,
            description="",
            affected_package=pkg_dict,
            sources=[],
            raw_evidence={},
            first_seen=datetime.utcnow(),
        ))
        await db.flush()   # write vuln row before campaign FK check

    campaign = CampaignModel(
        id=str(uuid.uuid4()),
        cve_id=body.cve_id,
        status=CampaignStatus.DISCOVERED.value,
        sla_tier=sla_tier.value,
        cvss_score=body.cvss_score,
        affected_package=pkg_dict,
        org_scope=body.org_scope,
        created_at=datetime.utcnow(),
        updated_at=datetime.utcnow(),
    )
    db.add(campaign)
    await db.commit()
    await db.refresh(campaign)

    # Notify and start analysis immediately
    from orchestrator.services.notifications import on_campaign_created
    from orchestrator.state_machine.campaign import start_analysis
    await on_campaign_created(campaign, db)
    await start_analysis(campaign.id, db)

    return {"campaign_id": campaign.id, "status": campaign.status, "sla_tier": campaign.sla_tier}


@router.get("")
async def list_campaigns(
    status: str | None = None,
    sla_tier: str | None = None,
    page: int = 1,
    limit: int = 25,
    db: AsyncSession = Depends(get_db),
):
    from var_core.db.models import VulnerabilityModel
    q = select(CampaignModel).order_by(CampaignModel.created_at.desc())
    if status:
        q = q.where(CampaignModel.status == status)
    if sla_tier:
        q = q.where(CampaignModel.sla_tier == sla_tier)
    q = q.offset((page - 1) * limit).limit(limit)
    result = await db.execute(q)
    items = result.scalars().all()

    out = []
    for c in items:
        vuln = await db.get(VulnerabilityModel, c.cve_id)
        out.append({
            "campaign_id": c.id,
            "cve_id": c.cve_id,
            "status": c.status,
            "sla_tier": c.sla_tier,
            "sla_deadline": c.sla_deadline,
            "cvss_score": c.cvss_score,
            "org_scope": c.org_scope,
            "created_at": c.created_at,
            "updated_at": c.updated_at,
            "title": vuln.title if vuln else c.cve_id,
            "severity": vuln.severity if vuln else "unknown",
        })
    return {"items": out, "page": page, "total": len(out)}


@router.get("/{campaign_id}")
async def get_campaign(campaign_id: str, db: AsyncSession = Depends(get_db)):
    from var_core.db.models import (
        VulnerabilityModel, BlastRadiusReportModel,
        RemediationPlanModel, RepoPatchModel, AuditEventModel, JiraIssueModel,
    )
    campaign = await _get_or_404(campaign_id, db)
    vuln = await db.get(VulnerabilityModel, campaign.cve_id)

    # Blast radius summary
    brr_summary = None
    if campaign.blast_radius_report_id:
        brr = await db.get(BlastRadiusReportModel, campaign.blast_radius_report_id)
        if brr:
            r = brr.report
            flags = r.get("flags", {})
            brr_summary = {
                "total_repos": flags.get("total_affected_repos", 0),
                "merge_order": r.get("merge_order", []),
                "affected_repos": r.get("affected_repos", []),
                "flags": flags,
            }

    # Plan summary
    plan_summary = None
    if campaign.remediation_plan_id:
        plan = await db.get(RemediationPlanModel, campaign.remediation_plan_id)
        if plan:
            p = plan.plan
            plan_summary = {
                "plan_id": plan.id,
                "summary": p.get("summary", {}),
                "repo_plans": p.get("repo_plans", []),
            }

    # Patches
    patches_q = await db.execute(
        select(RepoPatchModel).where(RepoPatchModel.campaign_id == campaign_id)
    )
    patches = [
        {
            "id": p.id, "repo_id": p.repo_id, "layer": p.layer, "status": p.status,
            "branch": p.branch, "commit_sha": p.commit_sha,
            "pr_id": p.pr_id, "pr_url": p.pr_url,
            "build_passed": p.build_passed, "scan_clean": p.scan_clean,
            "files_changed": p.files_changed, "patch_summary": p.patch_summary,
        }
        for p in patches_q.scalars().all()
    ]

    # Timeline
    events_q = await db.execute(
        select(AuditEventModel)
        .where(AuditEventModel.campaign_id == campaign_id)
        .order_by(AuditEventModel.ts.asc())
    )
    timeline = [
        {"event": e.event, "actor": e.actor, "ts": e.ts, "data": e.data}
        for e in events_q.scalars().all()
    ]

    # JIRA
    jira_q = await db.execute(
        select(JiraIssueModel).where(JiraIssueModel.campaign_id == campaign_id)
    )
    jira_row = jira_q.scalar_one_or_none()

    return {
        "campaign_id": campaign.id,
        "cve_id": campaign.cve_id,
        "status": campaign.status,
        "sla_tier": campaign.sla_tier,
        "sla_deadline": campaign.sla_deadline,
        "cvss_score": campaign.cvss_score,
        "org_scope": campaign.org_scope,
        "current_layer": campaign.current_layer,
        "created_at": campaign.created_at,
        "updated_at": campaign.updated_at,
        "affected_package": campaign.affected_package,
        "title": vuln.title if vuln else campaign.cve_id,
        "severity": vuln.severity if vuln else "unknown",
        "description": vuln.description if vuln else "",
        "blast_radius": brr_summary,
        "plan": plan_summary,
        "patches": patches,
        "timeline": timeline,
        "jira_issue_key": jira_row.issue_key if jira_row else None,
    }


@router.post("/{campaign_id}/approve-scope")
async def approve_scope(campaign_id: str, body: ApproveScopeRequest, db: AsyncSession = Depends(get_db)):
    from orchestrator.state_machine.campaign import on_scope_approved, transition
    campaign = await _get_or_404(campaign_id, db)
    if campaign.status != CampaignStatus.AWAITING_SCOPE.value:
        raise HTTPException(409, f"Campaign is in {campaign.status}, not AWAITING_SCOPE")
    if body.decision == "rejected":
        await transition(campaign_id, CampaignStatus.ABANDONED, db, actor=body.actor,
                         data={"reason": body.reason})
    else:
        await on_scope_approved(campaign_id, body.actor, body.excluded_repos, db)
    return {"campaign_id": campaign_id, "decision": body.decision}


@router.post("/{campaign_id}/approve-plan")
async def approve_plan(campaign_id: str, body: ApprovePlanRequest, db: AsyncSession = Depends(get_db)):
    from orchestrator.state_machine.campaign import on_plan_approved, transition, on_scope_approved
    campaign = await _get_or_404(campaign_id, db)
    if campaign.status != CampaignStatus.AWAITING_PLAN.value:
        raise HTTPException(409, f"Campaign is in {campaign.status}, not AWAITING_PLAN")
    if body.decision == "approved":
        await on_plan_approved(campaign_id, body.actor, db)
    else:
        await transition(campaign_id, CampaignStatus.PLANNING, db, actor=body.actor,
                         data={"notes": body.notes})
    return {"campaign_id": campaign_id, "decision": body.decision}


@router.post("/{campaign_id}/unblock")
async def unblock(campaign_id: str, body: UnblockRequest, db: AsyncSession = Depends(get_db)):
    from orchestrator.state_machine.campaign import transition, on_plan_approved
    campaign = await _get_or_404(campaign_id, db)
    if campaign.status != CampaignStatus.BLOCKED.value:
        raise HTTPException(409, f"Campaign is in {campaign.status}, not BLOCKED")
    match body.action:
        case "retry":
            await transition(campaign_id, CampaignStatus.IN_PROGRESS, db, actor=body.actor)
        case "replan":
            await transition(campaign_id, CampaignStatus.PLANNING, db, actor=body.actor)
        case "abandon":
            await transition(campaign_id, CampaignStatus.ABANDONED, db, actor=body.actor,
                             data={"notes": body.notes})
        case _:
            raise HTTPException(400, f"Unknown action: {body.action}")
    return {"campaign_id": campaign_id, "action": body.action}


@router.post("/{campaign_id}/abandon")
async def abandon(campaign_id: str, body: AbandonRequest, db: AsyncSession = Depends(get_db)):
    from orchestrator.state_machine.campaign import transition
    await _get_or_404(campaign_id, db)
    await transition(campaign_id, CampaignStatus.ABANDONED, db, actor=body.actor,
                     data={"reason": body.reason, "notes": body.notes, "review_date": body.review_date})
    return {"campaign_id": campaign_id, "status": "ABANDONED"}


async def _get_or_404(campaign_id: str, db: AsyncSession) -> CampaignModel:
    result = await db.execute(select(CampaignModel).where(CampaignModel.id == campaign_id))
    campaign = result.scalar_one_or_none()
    if not campaign:
        raise HTTPException(404, "Campaign not found")
    return campaign
