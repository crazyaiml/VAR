from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from var_core.db.session import get_db
from var_core.db.models import ApprovalRequestModel

router = APIRouter()


@router.get("/pending")
async def list_pending(gate: str | None = None, db: AsyncSession = Depends(get_db)):
    q = select(ApprovalRequestModel).where(ApprovalRequestModel.status == "pending")
    if gate:
        q = q.where(ApprovalRequestModel.gate == gate)
    result = await db.execute(q)
    items = result.scalars().all()
    return {"items": [{"approval_id": a.id, "campaign_id": a.campaign_id,
                        "gate": a.gate, "sla_deadline": a.sla_deadline} for a in items]}


@router.get("/{approval_id}")
async def get_approval(approval_id: str, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(ApprovalRequestModel).where(ApprovalRequestModel.id == approval_id)
    )
    appr = result.scalar_one_or_none()
    if not appr:
        raise HTTPException(404, "Approval not found")
    return appr
