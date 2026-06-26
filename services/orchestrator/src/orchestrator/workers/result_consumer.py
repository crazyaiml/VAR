"""
Background worker — consumes all agent result streams and drives the state machine.
Runs as a long-lived asyncio task inside the Orchestrator process.
"""
import asyncio
import logging

from datetime import datetime

from var_core.queue.streams import streams
from var_core.db.session import AsyncSessionLocal
from var_core.db.models import ScanModel
from var_core.schemas.queue_messages import (
    BlastRadiusCompletedMsg, BlastRadiusFailedMsg,
    PlanCompletedMsg, PlanFailedMsg,
    PatchCompletedMsg, PatchFailedMsg,
    ValidationPassedMsg, ValidationFailedMsg,
    PrMergedMsg, PrClosedMsg,
    ScanCompletedMsg, ScanFailedMsg,
)
from var_core.schemas.campaign import CampaignStatus
from orchestrator.state_machine import campaign as sm

logger = logging.getLogger(__name__)

CONSUMER_NAME = "orchestrator-1"


async def _update_scan(scan_id: str, status: str, db, **fields) -> None:
    scan = await db.get(ScanModel, scan_id)
    if not scan:
        logger.warning("Scan %s not found for status update", scan_id)
        return
    scan.status = status
    scan.updated_at = datetime.utcnow()
    for k, v in fields.items():
        setattr(scan, k, v)
    await db.commit()
RESULT_TOPICS = [
    ("dep_graph.results", "cg-orchestrator"),
    ("planner.results",   "cg-orchestrator"),
    ("fix.results",       "cg-orchestrator"),
    ("validator.results", "cg-orchestrator"),
    ("pr.results",        "cg-orchestrator"),
    ("scan.results",      "cg-orchestrator"),
]


class ResultConsumer:
    async def run(self) -> None:
        logger.info("ResultConsumer started")
        while True:
            try:
                await self._poll_once()
            except asyncio.CancelledError:
                logger.info("ResultConsumer stopping")
                break
            except Exception:
                logger.exception("ResultConsumer error — retrying in 5s")
                await asyncio.sleep(5)

    async def _poll_once(self) -> None:
        for topic, group in RESULT_TOPICS:
            async for msg_id, event, payload in streams.consume(topic, group, CONSUMER_NAME):
                try:
                    await self._handle(topic, event, payload)
                    await streams.ack(topic, group, msg_id)
                except Exception:
                    logger.exception("Failed to handle %s [%s] — will retry", event, msg_id)

    async def _handle(self, topic: str, event: str, payload: dict) -> None:
        async with AsyncSessionLocal() as db:
            match (topic, event):
                case ("dep_graph.results", "BLAST_RADIUS_COMPLETED"):
                    msg = BlastRadiusCompletedMsg(**payload)
                    await sm.on_blast_radius_completed(msg.campaign_id, msg.brr_id, msg.flags, db)

                case ("dep_graph.results", "BLAST_RADIUS_FAILED"):
                    msg = BlastRadiusFailedMsg(**payload)
                    await sm.transition(msg.campaign_id, CampaignStatus.BLOCKED, db,
                                        data={"error": msg.error.model_dump()})

                case ("planner.results", "PLAN_COMPLETED"):
                    msg = PlanCompletedMsg(**payload)
                    await sm.on_plan_completed(msg.campaign_id, msg.plan_id, db)

                case ("planner.results", "PLAN_FAILED"):
                    msg = PlanFailedMsg(**payload)
                    await sm.transition(msg.campaign_id, CampaignStatus.BLOCKED, db,
                                        data={"error": msg.error.model_dump()})

                case ("fix.results", "PATCH_COMPLETED"):
                    msg = PatchCompletedMsg(**payload)
                    await sm.on_patch_completed(msg.campaign_id, msg.repo_patch_id, db)

                case ("fix.results", "PATCH_FAILED"):
                    msg = PatchFailedMsg(**payload)
                    await sm.transition(msg.campaign_id, CampaignStatus.BLOCKED, db,
                                        data={"repo_patch_id": msg.repo_patch_id,
                                              "error": msg.error.model_dump()})

                case ("validator.results", "VALIDATION_PASSED"):
                    msg = ValidationPassedMsg(**payload)
                    await sm.on_validation_passed(msg.campaign_id, msg.repo_patch_id, db)

                case ("validator.results", "VALIDATION_FAILED"):
                    msg = ValidationFailedMsg(**payload)
                    await sm.transition(msg.campaign_id, CampaignStatus.BLOCKED, db,
                                        data={"repo_patch_id": msg.repo_patch_id,
                                              "stage": msg.failure_stage,
                                              "error": msg.error.model_dump()})

                case ("pr.results", "PR_MERGED"):
                    msg = PrMergedMsg(**payload)
                    await sm.on_pr_merged(msg.campaign_id, msg.repo_patch_id, db)

                case ("pr.results", "PR_CLOSED"):
                    msg = PrClosedMsg(**payload)
                    await sm.transition(msg.campaign_id, CampaignStatus.BLOCKED, db,
                                        data={"repo_patch_id": msg.repo_patch_id,
                                              "reason": msg.reason})

                case ("scan.results", "SCAN_COMPLETED"):
                    msg = ScanCompletedMsg(**payload)
                    await _update_scan(msg.scan_id, "completed", db,
                                       vulns_found=msg.vulns_found,
                                       campaigns_created=msg.campaigns_created,
                                       campaigns=msg.campaigns)

                case ("scan.results", "SCAN_FAILED"):
                    msg = ScanFailedMsg(**payload)
                    await _update_scan(msg.scan_id, "failed", db, error=msg.error)

                case _:
                    logger.warning("Unhandled event: %s / %s", topic, event)
