"""
Dependency Graph Agent — worker process.
Handles blast radius queries and scheduled org crawls.
"""
import asyncio
import logging
import uuid
from datetime import datetime

from var_core.queue.streams import streams
from var_core.schemas.queue_messages import (
    BlastRadiusRequestedMsg, BlastRadiusCompletedMsg, BlastRadiusFailedMsg,
)
from var_core.config import settings
from var_core.db.session import AsyncSessionLocal
from var_core.db.models import BlastRadiusReportModel

from dep_graph.graph.neo4j_client import neo4j
from dep_graph.graph.traversal import build_blast_radius_report
from dep_graph.crawler.repo_crawler import RepoCrawler

logger = logging.getLogger(__name__)
CONSUMER_GROUP = "cg-dep-graph"
CONSUMER_NAME  = "dep-graph-1"


async def handle_blast_radius(payload: dict) -> None:
    msg = BlastRadiusRequestedMsg(**payload)
    brr_id = f"brr-{uuid.uuid4()}"

    try:
        pkg = msg.vulnerable_package
        # Canonical package ID: ecosystem:name (no version — we match all versions)
        pkg_id = f"{pkg.ecosystem}:{pkg.name}"

        # 1. Find source repo (internal package only)
        source_repo = await neo4j.get_source_repo(pkg_id)

        # 2. Find all consumer repos
        consumer_rows = await neo4j.get_package_consumers(pkg_id, msg.max_hop_distance)

        # Fallback: when Neo4j is empty and org_scope names a specific repo,
        # treat that repo as the directly-affected consumer so the pipeline can proceed.
        if not source_repo and not consumer_rows and msg.org_scope and msg.org_scope.lower() != "all":
            logger.info(
                "Neo4j has no graph data for %s — using org_scope repo %s as fallback consumer",
                pkg_id, msg.org_scope,
            )
            consumer_rows = [{"repo_id": msg.org_scope, "hop_distance": 1, "tier": "standard", "team_owner": ""}]

        # 3. Detect cycles
        cycle_repos = await neo4j.detect_cycles()

        # 4. Get inter-repo edges for topological sort
        all_ids = ([source_repo["id"]] if source_repo else []) + [r["repo_id"] for r in consumer_rows]
        inter_edges = await neo4j.get_inter_repo_deps(all_ids) if all_ids else []

        # 5. Build report
        report = build_blast_radius_report(
            brr_id=brr_id,
            campaign_id=msg.campaign_id,
            cve_id=msg.job_id.split("-", 1)[-1] if "-" in msg.job_id else "",
            vulnerable_package=f"{pkg.name}@{pkg.affected_versions}",
            fixed_version=pkg.fixed_version,
            fix_type=pkg.fix_type.value,
            breaking_fix=pkg.breaking_fix,
            source_repo=source_repo,
            consumer_rows=consumer_rows,
            inter_repo_edges=inter_edges,
            cycle_repos=cycle_repos,
            org_policy={},
        )

        # 6. Persist report to Postgres
        async with AsyncSessionLocal() as db:
            db.add(BlastRadiusReportModel(
                id=brr_id,
                campaign_id=msg.campaign_id,
                report=report.model_dump(mode="json"),
                created_at=datetime.utcnow(),
            ))
            await db.commit()

        # 7. Publish result
        result = BlastRadiusCompletedMsg(
            job_id=msg.job_id,
            campaign_id=msg.campaign_id,
            brr_id=brr_id,
            flags=report.flags.model_dump(),
            correlation_id=msg.correlation_id,
        )
        await streams.publish("dep_graph.results", "BLAST_RADIUS_COMPLETED", result)
        logger.info("Blast radius completed for campaign %s: %d repos",
                    msg.campaign_id, report.flags.total_affected_repos)

    except Exception as e:
        logger.exception("Blast radius failed for %s", msg.campaign_id)
        err = BlastRadiusFailedMsg(
            job_id=msg.job_id,
            campaign_id=msg.campaign_id,
            error={"code": "GRAPH_ERROR", "message": str(e), "details": {}},
            correlation_id=msg.correlation_id,
        )
        await streams.publish("dep_graph.results", "BLAST_RADIUS_FAILED", err)


async def scheduled_crawl(crawler: RepoCrawler) -> None:
    """Full org crawl every 24h."""
    while True:
        try:
            count = await crawler.crawl_org()
            logger.info("Scheduled crawl complete: %d repos indexed", count)
        except Exception:
            logger.exception("Scheduled crawl failed")
        await asyncio.sleep(86_400)   # 24h


async def main() -> None:
    logging.basicConfig(level=settings.log_level)

    await neo4j.connect()
    await neo4j.ensure_constraints()
    await streams.connect()
    await streams.ensure_consumer_group("dep_graph.jobs", CONSUMER_GROUP)

    crawler = RepoCrawler(neo4j)

    # Kick off background crawl (runs immediately, then every 24h)
    asyncio.create_task(scheduled_crawl(crawler))

    logger.info("Dependency Graph Agent started")

    while True:
        try:
            async for msg_id, event, payload in streams.consume(
                "dep_graph.jobs", CONSUMER_GROUP, CONSUMER_NAME
            ):
                match event:
                    case "BLAST_RADIUS_REQUESTED":
                        await handle_blast_radius(payload)
                    case _:
                        logger.warning("Unknown event: %s", event)
                await streams.ack("dep_graph.jobs", CONSUMER_GROUP, msg_id)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Worker error — retrying in 5s")
            await asyncio.sleep(5)

    await neo4j.close()
    await streams.close()


if __name__ == "__main__":
    asyncio.run(main())
