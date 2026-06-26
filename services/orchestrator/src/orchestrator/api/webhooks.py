import uuid
import hashlib
from datetime import datetime

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from var_core.db.session import get_db
from var_core.db.models import WebhookRegistrationModel

router = APIRouter()


class RegisterWebhookRequest(BaseModel):
    url: str
    events: list[str]
    secret: str


@router.post("", status_code=201)
async def register_webhook(body: RegisterWebhookRequest, db: AsyncSession = Depends(get_db)):
    secret_hash = hashlib.sha256(body.secret.encode()).hexdigest()
    reg = WebhookRegistrationModel(
        id=str(uuid.uuid4()),
        url=body.url,
        events=body.events,
        secret_hash=secret_hash,
        active=True,
        created_at=datetime.utcnow(),
    )
    db.add(reg)
    await db.commit()
    return {"webhook_id": reg.id, "url": reg.url, "events": reg.events}
