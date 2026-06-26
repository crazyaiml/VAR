"""
Neo4j async client — thin wrapper around the official driver.
All graph mutations (upsert) and reads go through here.
"""
import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Any

from neo4j import AsyncGraphDatabase, AsyncDriver

from var_core.config import settings

logger = logging.getLogger(__name__)


class Neo4jClient:
    def __init__(self) -> None:
        self._driver: AsyncDriver | None = None
        # Cap concurrent writes to 3 to avoid Neo4j deadlocks from overlapping MERGE transactions
        self._write_sem = asyncio.Semaphore(3)

    async def connect(self) -> None:
        self._driver = AsyncGraphDatabase.driver(
            settings.neo4j_uri,
            auth=(settings.neo4j_user, settings.neo4j_password),
        )
        await self._driver.verify_connectivity()
        logger.info("Neo4j connected: %s", settings.neo4j_uri)

    async def close(self) -> None:
        if self._driver:
            await self._driver.close()

    @asynccontextmanager
    async def session(self):
        if not self._driver:
            raise RuntimeError("Neo4jClient not connected")
        async with self._driver.session() as s:
            yield s

    async def run(self, query: str, max_retries: int = 3, **params: Any) -> list[dict]:
        """Execute query, serialising writes via semaphore and retrying on deadlock."""
        from neo4j.exceptions import TransientError
        async with self._write_sem:
            for attempt in range(max_retries):
                try:
                    async with self.session() as s:
                        result = await s.run(query, **params)
                        return await result.data()
                except TransientError:
                    if attempt == max_retries - 1:
                        raise
                    await asyncio.sleep(0.2 * (attempt + 1))
        return []  # unreachable

    # ── Schema bootstrap ──────────────────────────────────────────

    async def ensure_constraints(self) -> None:
        constraints = [
            "CREATE CONSTRAINT repo_id IF NOT EXISTS FOR (r:Repo)    REQUIRE r.id IS UNIQUE",
            "CREATE CONSTRAINT pkg_id  IF NOT EXISTS FOR (p:Package) REQUIRE p.id IS UNIQUE",
            "CREATE CONSTRAINT vuln_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.cve_id IS UNIQUE",
        ]
        for c in constraints:
            try:
                await self.run(c)
            except Exception as e:
                if "equivalent" not in str(e).lower():
                    logger.warning("Constraint skipped: %s", e)

    # ── Upserts ───────────────────────────────────────────────────

    async def upsert_repo(self, repo: dict) -> None:
        await self.run(
            """
            MERGE (r:Repo {id: $id})
            SET r.ecosystem   = $ecosystem,
                r.scm         = $scm,
                r.default_branch = $default_branch,
                r.team_owner  = $team_owner,
                r.tier        = $tier,
                r.archived    = $archived,
                r.updated_at  = timestamp()
            """,
            **repo,
        )

    async def upsert_package(self, pkg: dict) -> None:
        await self.run(
            """
            MERGE (p:Package {id: $id})
            SET p.registry    = $registry,
                p.is_internal = $is_internal,
                p.name        = $name,
                p.version     = $version,
                p.updated_at  = timestamp()
            """,
            **pkg,
        )

    async def upsert_depends_on(
        self, repo_id: str, pkg_id: str, version_constraint: str, is_dev: bool = False
    ) -> None:
        await self.run(
            """
            MATCH (r:Repo    {id: $repo_id})
            MATCH (p:Package {id: $pkg_id})
            MERGE (r)-[d:DEPENDS_ON]->(p)
            SET d.version_constraint = $vc,
                d.is_dev             = $is_dev,
                d.updated_at         = timestamp()
            """,
            repo_id=repo_id,
            pkg_id=pkg_id,
            vc=version_constraint,
            is_dev=is_dev,
        )

    async def upsert_publishes(self, repo_id: str, pkg_id: str) -> None:
        await self.run(
            """
            MATCH (r:Repo    {id: $repo_id})
            MATCH (p:Package {id: $pkg_id})
            MERGE (r)-[:PUBLISHES]->(p)
            """,
            repo_id=repo_id,
            pkg_id=pkg_id,
        )

    async def upsert_vulnerability(self, cve_id: str, pkg_id: str, fixed_version: str) -> None:
        await self.run(
            """
            MERGE (v:Vulnerability {cve_id: $cve_id})
            SET v.fixed_version = $fixed_version
            WITH v
            MATCH (p:Package {id: $pkg_id})
            MERGE (p)-[:AFFECTED_BY]->(v)
            """,
            cve_id=cve_id,
            pkg_id=pkg_id,
            fixed_version=fixed_version,
        )

    # ── Reads ─────────────────────────────────────────────────────

    async def get_repo(self, repo_id: str) -> dict | None:
        rows = await self.run("MATCH (r:Repo {id: $id}) RETURN r", id=repo_id)
        return dict(rows[0]["r"]) if rows else None

    async def get_package_consumers(self, pkg_id: str, max_hops: int = 5) -> list[dict]:
        """All repos that depend on pkg_id (direct + transitive)."""
        return await self.run(
            f"""
            MATCH path = (r:Repo)-[:DEPENDS_ON*1..{max_hops}]->(p:Package {{id: $pkg_id}})
            WHERE r.archived = false
            RETURN DISTINCT r.id        AS repo_id,
                            r.team_owner AS team_owner,
                            r.tier       AS tier,
                            min(length(path)) AS hop_distance
            ORDER BY hop_distance
            """,
            pkg_id=pkg_id,
        )

    async def get_source_repo(self, pkg_id: str) -> dict | None:
        """Repo that publishes this package (internal packages only)."""
        rows = await self.run(
            "MATCH (r:Repo)-[:PUBLISHES]->(p:Package {id: $pkg_id}) RETURN r",
            pkg_id=pkg_id,
        )
        return dict(rows[0]["r"]) if rows else None

    async def get_inter_repo_deps(self, repo_ids: list[str]) -> list[dict]:
        """Edges between affected repos (for topological sort)."""
        return await self.run(
            """
            MATCH (r1:Repo)-[:DEPENDS_ON]->(p:Package)<-[:PUBLISHES]-(r2:Repo)
            WHERE r1.id IN $ids AND r2.id IN $ids
            RETURN r1.id AS dependent, r2.id AS dependency
            """,
            ids=repo_ids,
        )

    async def detect_cycles(self) -> list[str]:
        rows = await self.run(
            "MATCH (r:Repo)-[:DEPENDS_ON*]->(r) RETURN DISTINCT r.id AS repo_id"
        )
        return [r["repo_id"] for r in rows]

    async def get_repo_dependencies(self, repo_id: str) -> list[dict]:
        return await self.run(
            """
            MATCH (r:Repo {id: $repo_id})-[d:DEPENDS_ON]->(p:Package)
            RETURN p.id AS pkg_id, p.name AS name, p.version AS version,
                   p.is_internal AS is_internal, d.version_constraint AS version_constraint,
                   d.is_dev AS is_dev
            """,
            repo_id=repo_id,
        )


neo4j = Neo4jClient()
