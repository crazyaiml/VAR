"""
Vulnerability ingestion API.

POST /api/v1/vulnerabilities/ingest
  Accepts a raw Trivy or Snyk JSON report, normalises it, upserts vulnerabilities,
  and auto-creates campaigns for CRITICAL/HIGH findings with no open campaign.
"""
import logging
import uuid
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_

from var_core.db.session import get_db
from var_core.db.models import VulnerabilityModel, CampaignModel
from var_core.schemas.vulnerability import NormalizedVuln, VulnSeverity
from var_core.schemas.campaign import CampaignStatus, SLATier

logger = logging.getLogger(__name__)
router = APIRouter()

# Only these severities trigger an automatic campaign
_AUTO_CAMPAIGN_SEVERITIES = {VulnSeverity.CRITICAL, VulnSeverity.HIGH}

# Campaign statuses that mean "already being handled"
_OPEN_STATUSES = {
    CampaignStatus.DISCOVERED.value,
    CampaignStatus.ANALYZING.value,
    CampaignStatus.AWAITING_SCOPE.value,
    CampaignStatus.PLANNING.value,
    CampaignStatus.AWAITING_PLAN.value,
    CampaignStatus.IN_PROGRESS.value,
    CampaignStatus.VALIDATING.value,
    CampaignStatus.BLOCKED.value,
    CampaignStatus.PR_OPEN.value,
}


# ── request / response models ─────────────────────────────────────

class IngestRequest(BaseModel):
    source: str                         # "trivy" | "snyk"
    raw_report: Any                     # raw JSON blob from the scanner
    repo_hint: str | None = None        # e.g. "myorg/my-service" — used when scanner doesn't embed it
    submitted_by: str = ""
    scan_timestamp: datetime | None = None
    auto_campaign: bool = True          # set False to ingest without creating campaigns


class IngestResponse(BaseModel):
    ingestion_id: str
    source: str
    parsed: int
    upserted: int
    deduplicated: int
    campaigns_created: int
    campaigns_deduplicated: int         # existing open campaigns found for this scan's findings
    campaigns: list[dict]               # [{cve_id, campaign_id, status, is_new}] — new + existing
    skipped_low_severity: int


# ── adapter registry ──────────────────────────────────────────────

def _get_adapter(source: str):
    if source == "trivy":
        from orchestrator.vuln_parser.trivy import parse
        return parse
    if source == "snyk":
        from orchestrator.vuln_parser.snyk import parse
        return parse
    raise HTTPException(400, f"Unknown source '{source}'. Supported: trivy, snyk")


# ── ingest endpoint ───────────────────────────────────────────────

@router.post("/ingest", response_model=IngestResponse, status_code=202)
async def ingest(body: IngestRequest, db: AsyncSession = Depends(get_db)):
    ingestion_id = str(uuid.uuid4())
    adapter = _get_adapter(body.source)

    # 1. Parse
    try:
        findings: list[NormalizedVuln] = adapter(body.raw_report, body.repo_hint)
    except Exception as e:
        logger.exception("Failed to parse %s report", body.source)
        raise HTTPException(422, f"Parse error: {e}") from e

    if not findings:
        return IngestResponse(
            ingestion_id=ingestion_id, source=body.source,
            parsed=0, upserted=0, deduplicated=0,
            campaigns_created=0, campaigns=[], skipped_low_severity=0,
            campaigns_deduplicated=0,
        )

    # 2. Upsert vulnerabilities
    upserted = deduplicated = skipped_sev = 0
    vuln_rows: list[NormalizedVuln] = []

    for vuln in findings:
        if vuln.severity not in _AUTO_CAMPAIGN_SEVERITIES:
            # Still upsert the vuln record, just don't auto-campaign
            skipped_sev += 1

        existing = await db.get(VulnerabilityModel, vuln.cve_id)
        if existing:
            # Merge: append source if new, keep highest CVSS
            sources: list = existing.sources or []
            if body.source not in sources:
                sources.append(body.source)
                existing.sources = sources
            if vuln.cvss_v3 > existing.cvss_v3:
                existing.cvss_v3 = vuln.cvss_v3
                existing.cvss_vector = vuln.cvss_vector
            deduplicated += 1
        else:
            db.add(VulnerabilityModel(
                id=vuln.cve_id,
                cvss_v3=vuln.cvss_v3,
                cvss_vector=vuln.cvss_vector,
                severity=vuln.severity.value,
                title=vuln.title,
                description=vuln.description,
                affected_package=vuln.affected_package.model_dump(mode="json"),
                sources=[body.source],
            ))
            upserted += 1

        vuln_rows.append(vuln)

    await db.commit()

    # 3. Auto-create campaigns for CRITICAL/HIGH with no open campaign
    campaigns_created: list[dict] = []
    existing_campaigns: list[dict] = []

    if body.auto_campaign:
        for vuln in vuln_rows:
            if vuln.severity not in _AUTO_CAMPAIGN_SEVERITIES:
                continue

            # Check for existing open campaign
            open_q = await db.execute(
                select(CampaignModel).where(
                    CampaignModel.cve_id == vuln.cve_id,
                    CampaignModel.status.in_(list(_OPEN_STATUSES)),
                ).limit(1)
            )
            existing = open_q.scalar_one_or_none()
            if existing:
                existing_campaigns.append({
                    "cve_id": vuln.cve_id,
                    "campaign_id": existing.id,
                    "status": existing.status,
                    "is_new": False,
                })
                continue

            campaign_id = await _create_campaign(vuln, db)
            campaigns_created.append({
                "cve_id": vuln.cve_id,
                "campaign_id": campaign_id,
                "status": CampaignStatus.DISCOVERED.value,
                "is_new": True,
            })

    all_campaigns = campaigns_created + existing_campaigns
    logger.info(
        "Ingestion %s (%s): parsed=%d upserted=%d dedup=%d new_campaigns=%d dedup_campaigns=%d",
        ingestion_id, body.source,
        len(findings), upserted, deduplicated, len(campaigns_created), len(existing_campaigns),
    )

    return IngestResponse(
        ingestion_id=ingestion_id,
        source=body.source,
        parsed=len(findings),
        upserted=upserted,
        deduplicated=deduplicated,
        campaigns_created=len(campaigns_created),
        campaigns_deduplicated=len(existing_campaigns),
        campaigns=all_campaigns,
        skipped_low_severity=skipped_sev,
    )


async def _create_campaign(vuln: NormalizedVuln, db: AsyncSession) -> str:
    from orchestrator.state_machine.campaign import start_analysis
    from orchestrator.services.notifications import on_campaign_created

    pkg = vuln.affected_package
    sla = _severity_to_sla(vuln.severity)
    campaign_id = str(uuid.uuid4())
    now = datetime.utcnow()

    campaign = CampaignModel(
        id=campaign_id,
        cve_id=vuln.cve_id,
        status=CampaignStatus.DISCOVERED.value,
        sla_tier=sla,
        cvss_score=vuln.cvss_v3,
        affected_package={
            "ecosystem": pkg.ecosystem.value,
            "name": pkg.name,
            "affected_versions": pkg.affected_versions,
            "fixed_version": pkg.fixed_version,
            "fix_type": pkg.fix_type.value,
        },
        org_scope=vuln.affected_repo or "all",
        created_at=now,
        updated_at=now,
    )
    db.add(campaign)
    await db.commit()
    await db.refresh(campaign)

    try:
        await on_campaign_created(campaign, db)
    except Exception:
        logger.warning("Notification failed for auto-campaign %s", campaign_id)

    await start_analysis(campaign_id, db)

    logger.info(
        "Auto-created campaign %s for %s (severity=%s, CVSS=%.1f)",
        campaign_id, vuln.cve_id, vuln.severity.value, vuln.cvss_v3,
    )
    return campaign_id


def _severity_to_sla(severity: VulnSeverity) -> str:
    return {
        VulnSeverity.CRITICAL: SLATier.CRITICAL.value,
        VulnSeverity.HIGH:     SLATier.HIGH.value,
        VulnSeverity.MEDIUM:   SLATier.MEDIUM.value,
        VulnSeverity.LOW:      SLATier.LOW.value,
    }.get(severity, SLATier.LOW.value)


# ── read endpoints (unchanged) ────────────────────────────────────

@router.get("/{cve_id}")
async def get_vulnerability(cve_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(VulnerabilityModel).where(VulnerabilityModel.id == cve_id))
    vuln = result.scalar_one_or_none()
    if not vuln:
        raise HTTPException(404, "Vulnerability not found")
    return vuln


@router.get("")
async def list_vulnerabilities(
    severity: str | None = None,
    ecosystem: str | None = None,
    search: str | None = None,
    page: int = 1,
    limit: int = 200,
    db: AsyncSession = Depends(get_db),
):
    # VulnerabilityModel stores severity lowercase; package/ecosystem live inside affected_package JSON
    q = select(VulnerabilityModel)
    if severity:
        q = q.where(VulnerabilityModel.severity == severity.lower())
    if search:
        term = f"%{search}%"
        q = q.where(or_(
            VulnerabilityModel.id.ilike(term),
            VulnerabilityModel.title.ilike(term),
        ))
    result = await db.execute(q.offset((page - 1) * limit).limit(limit))
    vulns = result.scalars().all()

    # Client-provided ecosystem filter (applied in Python since it's in JSON)
    if ecosystem:
        eco = ecosystem.lower()
        vulns = [v for v in vulns if (v.affected_package or {}).get("ecosystem", "").lower() == eco]

    # Package-name search (also in JSON — apply in Python)
    if search:
        term_lower = search.lower()
        vulns = [v for v in vulns if
                 term_lower in v.id.lower() or
                 term_lower in v.title.lower() or
                 term_lower in (v.affected_package or {}).get("name", "").lower()]

    # Fetch open campaign IDs per CVE in one query
    cve_ids = [v.id for v in vulns]
    camp_rows = (await db.execute(
        select(CampaignModel.cve_id, CampaignModel.id).where(CampaignModel.cve_id.in_(cve_ids))
    )).all() if cve_ids else []
    campaigns_by_cve: dict[str, list[str]] = {}
    for row in camp_rows:
        campaigns_by_cve.setdefault(row.cve_id, []).append(row.id)

    items = []
    for v in vulns:
        pkg = v.affected_package or {}
        items.append({
            "cve_id": v.id,
            "title": v.title,
            "description": v.description,
            "severity": v.severity.upper(),
            "cvss_score": v.cvss_v3,
            "package_name": pkg.get("name", ""),
            "ecosystem": pkg.get("ecosystem", ""),
            "fix_type": pkg.get("fix_type", ""),
            "fixed_version": pkg.get("fixed_version"),
            "sources": v.sources or [],
            "open_campaigns": campaigns_by_cve.get(v.id, []),
        })

    # Apply pagination after in-Python filtering
    start = (page - 1) * limit
    return {"items": items[start:start + limit], "page": page, "total": len(items)}
