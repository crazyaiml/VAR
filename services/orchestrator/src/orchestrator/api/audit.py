from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from var_core.db.session import get_db
from var_core.db.models import AuditEventModel

router = APIRouter()


@router.get("/campaigns/{campaign_id}/audit-log")
async def get_audit_log(campaign_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(AuditEventModel)
        .where(AuditEventModel.campaign_id == campaign_id)
        .order_by(AuditEventModel.ts)
    )
    events = result.scalars().all()
    if not events:
        raise HTTPException(404, "Campaign not found or no events")
    return {
        "campaign_id": campaign_id,
        "events": [
            {"ts": e.ts, "event": e.event, "actor": e.actor, "data": e.data}
            for e in events
        ],
    }
