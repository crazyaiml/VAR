"""
Scan trigger API.

POST /api/v1/scans              — queue a new repo scan (Trivy or Snyk)
GET  /api/v1/scans              — list recent scans
GET  /api/v1/scans/{id}         — poll scan status
POST /api/v1/scans/{id}/fix-all — fix every vulnerability in one branch + PR
GET  /api/v1/scans/{id}/fix-all — poll fix-all job status
"""
import asyncio
import logging
import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from var_core.db.session import get_db
from var_core.db.models import ScanModel
from var_core.queue.streams import streams
from var_core.schemas.queue_messages import ScanJobMsg

logger = logging.getLogger(__name__)
router = APIRouter()


# ── request / response ────────────────────────────────────────────

class ScanRequest(BaseModel):
    repo_url: str                          # e.g. "github.com/org/repo" or "org/repo"
    branch: str = "main"
    scanner: Literal["trivy", "snyk"] = "trivy"
    submitted_by: str = "ui"


class ScanResponse(BaseModel):
    scan_id: str
    repo_url: str
    branch: str
    scanner: str
    status: str
    vulns_found: int
    campaigns_created: int
    campaigns: list[dict]
    error: str
    submitted_by: str
    created_at: str
    updated_at: str


# ── helpers ───────────────────────────────────────────────────────

class FixAllResponse(BaseModel):
    scan_id: str
    fix_all_status: str
    fix_all_result: dict | None


def _to_response(scan: ScanModel) -> ScanResponse:
    return ScanResponse(
        scan_id=scan.id,
        repo_url=scan.repo_url,
        branch=scan.branch,
        scanner=scan.scanner,
        status=scan.status,
        vulns_found=scan.vulns_found or 0,
        campaigns_created=scan.campaigns_created or 0,
        campaigns=scan.result_campaigns or [],
        error=scan.error or "",
        submitted_by=scan.submitted_by or "",
        created_at=scan.created_at.isoformat(),
        updated_at=scan.updated_at.isoformat(),
    )


def _normalise_repo_url(raw: str) -> str:
    """Accept 'org/repo', 'github.com/org/repo', or full HTTPS URLs."""
    url = raw.strip().rstrip("/")
    if url.startswith("https://"):
        url = url[8:]
    if url.startswith("http://"):
        url = url[7:]
    return url


# ── endpoints ─────────────────────────────────────────────────────

@router.post("", response_model=ScanResponse, status_code=202)
async def create_scan(body: ScanRequest, db: AsyncSession = Depends(get_db)):
    repo_url = _normalise_repo_url(body.repo_url)
    if not repo_url:
        raise HTTPException(422, "repo_url is required")

    scan_id = str(uuid.uuid4())
    now = datetime.utcnow()
    scan = ScanModel(
        id=scan_id,
        repo_url=repo_url,
        branch=body.branch,
        scanner=body.scanner,
        status="queued",
        submitted_by=body.submitted_by,
        created_at=now,
        updated_at=now,
    )
    db.add(scan)
    await db.commit()
    await db.refresh(scan)

    await streams.publish("scan.jobs", "SCAN_REQUESTED", ScanJobMsg(
        scan_id=scan_id,
        repo_url=repo_url,
        branch=body.branch,
        scanner=body.scanner,
        submitted_by=body.submitted_by,
    ))

    logger.info("Queued %s scan for %s [%s]", body.scanner, repo_url, scan_id)
    return _to_response(scan)


@router.get("/{scan_id}", response_model=ScanResponse)
async def get_scan(scan_id: str, db: AsyncSession = Depends(get_db)):
    scan = await db.get(ScanModel, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return _to_response(scan)


@router.get("", response_model=dict)
async def list_scans(
    page: int = 1,
    limit: int = 20,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(ScanModel).order_by(desc(ScanModel.created_at))
        .offset((page - 1) * limit).limit(limit)
    )
    scans = result.scalars().all()
    return {"items": [_to_response(s) for s in scans], "page": page}


@router.get("/repositories/list", response_model=list[dict])
async def list_repositories(db: AsyncSession = Depends(get_db)):
    """Return one summary row per distinct repo_url, using the latest scan per repo."""
    from sqlalchemy import func, text
    from var_core.db.models import CampaignModel

    # Latest scan per repo
    subq = (
        select(
            ScanModel.repo_url,
            func.max(ScanModel.created_at).label("latest_at"),
        )
        .group_by(ScanModel.repo_url)
        .subquery()
    )
    rows = await db.execute(
        select(ScanModel)
        .join(subq, (ScanModel.repo_url == subq.c.repo_url) &
                    (ScanModel.created_at == subq.c.latest_at))
        .order_by(ScanModel.created_at.desc())
    )
    scans = rows.scalars().all()

    from var_core.db.models import VulnerabilityModel

    # Collect all CVE IDs from scan result_campaigns to count actual stored vulns per repo
    result = []
    for scan in scans:
        camp_rows = await db.execute(
            select(CampaignModel.status, CampaignModel.cve_id, func.count().label("n"))
            .where(CampaignModel.org_scope.ilike(f"%{scan.repo_url.split('/')[-1]}%"))
            .group_by(CampaignModel.status, CampaignModel.cve_id)
        )
        rows = camp_rows.all()
        by_status: dict[str, int] = {}
        for r in rows:
            by_status[r.status] = by_status.get(r.status, 0) + 1
        open_count = sum(v for k, v in by_status.items()
                         if k not in ("RESOLVED", "ABANDONED"))

        # Actual vuln count from DB (not stale scan.vulns_found)
        cve_ids_in_scan = list({c["cve_id"] for c in (scan.result_campaigns or []) if c.get("cve_id")})
        if cve_ids_in_scan:
            vuln_count_row = await db.execute(
                select(func.count()).where(VulnerabilityModel.id.in_(cve_ids_in_scan))
            )
            actual_vuln_count = vuln_count_row.scalar() or 0
        else:
            actual_vuln_count = scan.vulns_found or 0

        result.append({
            "repo_url": scan.repo_url,
            "latest_scan_id": scan.id,
            "last_scanned": scan.created_at.isoformat(),
            "scanner": scan.scanner,
            "vulns_found": actual_vuln_count,
            "fix_all_status": scan.fix_all_status or "none",
            "fix_all_result": scan.fix_all_result,
            "open_campaigns": open_count,
            "campaigns_by_status": by_status,
        })
    return result


@router.delete("/repositories", status_code=200)
async def delete_repository(repo_url: str, db: AsyncSession = Depends(get_db)):
    """Delete all data tied to a repository: scans, campaigns (+ all dependents), and orphan vulns."""
    from sqlalchemy import delete as sql_delete
    from var_core.db.models import (
        CampaignModel, VulnerabilityModel, RepoPatchModel,
        AuditEventModel, ApprovalRequestModel, BlastRadiusReportModel,
        RemediationPlanModel, JiraIssueModel,
    )

    repo_url = _normalise_repo_url(repo_url)
    slug = repo_url.split("/")[-1]

    # Campaigns whose org_scope mentions this repo
    camp_rows = await db.execute(
        select(CampaignModel.id, CampaignModel.cve_id)
        .where(CampaignModel.org_scope.ilike(f"%{slug}%"))
    )
    camps = camp_rows.all()
    campaign_ids = [r.id for r in camps]
    cve_ids     = list({r.cve_id for r in camps})

    if campaign_ids:
        for Model in (JiraIssueModel, RepoPatchModel, AuditEventModel,
                      ApprovalRequestModel, BlastRadiusReportModel, RemediationPlanModel):
            await db.execute(sql_delete(Model).where(Model.campaign_id.in_(campaign_ids)))
        await db.execute(sql_delete(CampaignModel).where(CampaignModel.id.in_(campaign_ids)))

    await db.execute(sql_delete(ScanModel).where(ScanModel.repo_url == repo_url))

    # Delete vulns no longer referenced by any campaign
    if cve_ids:
        still_used = (await db.execute(
            select(CampaignModel.cve_id).where(CampaignModel.cve_id.in_(cve_ids)).distinct()
        )).scalars().all()
        orphans = [c for c in cve_ids if c not in set(still_used)]
        if orphans:
            await db.execute(sql_delete(VulnerabilityModel).where(VulnerabilityModel.id.in_(orphans)))

    await db.commit()
    logger.info("Deleted repository %s (%d campaigns)", repo_url, len(campaign_ids))
    return {"deleted": True, "repo_url": repo_url, "campaigns_removed": len(campaign_ids)}


@router.post("/{scan_id}/fix-all", response_model=FixAllResponse, status_code=202)
async def start_fix_all(scan_id: str, background_tasks: BackgroundTasks,
                        db: AsyncSession = Depends(get_db)):
    """Start a fix-all job for this scan: one branch + one PR with every fixable vuln."""
    from orchestrator.api.fix_all import run_fix_all

    scan = await db.get(ScanModel, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status != "completed":
        raise HTTPException(409, "Scan must be completed before running fix-all")
    if scan.fix_all_status == "running":
        raise HTTPException(409, "Fix-all already running for this scan")

    background_tasks.add_task(run_fix_all, scan_id)
    logger.info("Fix-all started for scan %s", scan_id)
    return FixAllResponse(scan_id=scan_id, fix_all_status="running", fix_all_result=None)


@router.get("/{scan_id}/fix-all", response_model=FixAllResponse)
async def get_fix_all(scan_id: str, db: AsyncSession = Depends(get_db)):
    """Poll fix-all status for a scan."""
    scan = await db.get(ScanModel, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return FixAllResponse(scan_id=scan_id,
                          fix_all_status=scan.fix_all_status or "none",
                          fix_all_result=scan.fix_all_result)
