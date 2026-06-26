"""
Vulnerability Parser / Scan Runner — worker process.
Consumes scan.jobs from Redis Streams, clones repos, runs Trivy/Snyk,
and pushes findings through the orchestrator ingest endpoint.
"""
import asyncio
import logging

from var_core.queue.streams import streams
from var_core.config import settings
from var_core.schemas.queue_messages import ScanJobMsg

from vuln_parser.scanner import handle_scan_job

logger = logging.getLogger(__name__)

CONSUMER_NAME = "vuln-parser-1"


async def main() -> None:
    logging.basicConfig(level=settings.log_level)
    await streams.connect()
    await streams.ensure_consumer_group("scan.jobs", "cg-vuln-parser")
    logger.info("Vuln-parser / Scan runner started")

    while True:
        try:
            await _poll_once()
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Poll error — retrying in 5s")
            await asyncio.sleep(5)


async def _poll_once() -> None:
    async for msg_id, event, payload in streams.consume(
        "scan.jobs", "cg-vuln-parser", CONSUMER_NAME
    ):
        if event != "SCAN_REQUESTED":
            logger.warning("Unknown event on scan.jobs: %s", event)
            await streams.ack("scan.jobs", "cg-vuln-parser", msg_id)
            continue
        try:
            msg = ScanJobMsg(**payload)
            await handle_scan_job(msg)
            await streams.ack("scan.jobs", "cg-vuln-parser", msg_id)
        except Exception:
            logger.exception("Failed to process scan job %s", payload.get("scan_id"))


if __name__ == "__main__":
    asyncio.run(main())
