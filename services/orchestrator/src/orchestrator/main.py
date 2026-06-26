import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from var_core.queue.streams import streams
from var_core.config import settings as app_settings

from orchestrator.api import campaigns, approvals, vulnerabilities, webhooks, audit, settings, scans
from orchestrator.workers.result_consumer import ResultConsumer
from orchestrator.services.syslog_client import syslog

logging.basicConfig(level=app_settings.log_level)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    await streams.connect()
    await syslog.connect()
    await streams.ensure_consumer_group("dep_graph.results", "cg-orchestrator")
    await streams.ensure_consumer_group("planner.results",   "cg-orchestrator")
    await streams.ensure_consumer_group("fix.results",       "cg-orchestrator")
    await streams.ensure_consumer_group("validator.results", "cg-orchestrator")
    await streams.ensure_consumer_group("pr.results",        "cg-orchestrator")
    await streams.ensure_consumer_group("scan.results",      "cg-orchestrator")

    consumer = ResultConsumer()
    task = asyncio.create_task(consumer.run())
    logger.info("VAR Orchestrator started")

    yield

    # Shutdown
    task.cancel()
    await streams.close()
    await syslog.close()
    logger.info("VAR Orchestrator stopped")


app = FastAPI(
    title="VAR — Vulnerability Analysis & Remediation",
    version="1.0.0",
    docs_url="/docs",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],   # tighten in production
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(campaigns.router,      prefix="/api/v1/campaigns",      tags=["campaigns"])
app.include_router(vulnerabilities.router, prefix="/api/v1/vulnerabilities", tags=["vulnerabilities"])
app.include_router(approvals.router,      prefix="/api/v1/approvals",       tags=["approvals"])
app.include_router(webhooks.router,       prefix="/api/v1/webhooks",        tags=["webhooks"])
app.include_router(audit.router,          prefix="/api/v1",                 tags=["audit"])
app.include_router(settings.router,       prefix="/api/v1/settings",         tags=["settings"])
app.include_router(scans.router,          prefix="/api/v1/scans",            tags=["scans"])


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "orchestrator"}
