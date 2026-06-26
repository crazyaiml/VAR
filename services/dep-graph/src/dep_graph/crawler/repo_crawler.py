"""
Repo crawler — fetches manifest files from GitHub/Bitbucket via API (no full clone)
and ingests the dependency graph into Neo4j.
"""
import asyncio
import logging
from base64 import b64decode

import httpx

from var_core.config import settings
from dep_graph.graph.neo4j_client import Neo4jClient
from dep_graph.crawler.manifest_parser import parse_manifest, PARSERS

logger = logging.getLogger(__name__)

MANIFEST_FILENAMES = list(PARSERS.keys())
GITHUB_API = "https://api.github.com"


class RepoCrawler:
    def __init__(self, neo4j: Neo4jClient) -> None:
        self.neo4j = neo4j
        self._internal_prefixes = settings.internal_pkg_prefixes

    def _is_internal(self, pkg_name: str) -> bool:
        return any(pkg_name.startswith(p) for p in self._internal_prefixes)

    # ── GitHub ────────────────────────────────────────────────────

    async def _gh_headers(self) -> dict:
        from var_core.scm.github_auth import get_installation_token
        token_info = await get_installation_token()
        return {
            "Authorization": f"Bearer {token_info.token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    async def list_org_repos(self, client: httpx.AsyncClient) -> list[dict]:
        """List repos for the configured account — works for both orgs and personal accounts."""
        account = settings.org_scm_namespace
        repos: list[dict] = []
        page = 1

        # Try org endpoint first, fall back to user endpoint for personal accounts
        async def _fetch(endpoint: str) -> list[dict] | None:
            resp = await client.get(
                endpoint,
                params={"per_page": 100, "page": page, "type": "all"},
                headers=await self._gh_headers(),
            )
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            return resp.json()

        while True:
            batch = await _fetch(f"{GITHUB_API}/orgs/{account}/repos")
            if batch is None:
                # Personal account
                batch = await _fetch(f"{GITHUB_API}/users/{account}/repos")
            if not batch:
                break
            repos.extend(batch)
            page += 1
        return repos

    async def fetch_manifest(
        self, client: httpx.AsyncClient, repo_full_name: str, filename: str, branch: str
    ) -> str | None:
        resp = await client.get(
            f"{GITHUB_API}/repos/{repo_full_name}/contents/{filename}",
            params={"ref": branch},
            headers=await self._gh_headers(),   # uses installation token
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        data = resp.json()
        if data.get("encoding") == "base64":
            return b64decode(data["content"]).decode("utf-8", errors="replace")
        return None

    # ── Crawl single repo ─────────────────────────────────────────

    async def crawl_repo(self, client: httpx.AsyncClient, repo_meta: dict) -> None:
        repo_id = repo_meta["full_name"]
        branch = repo_meta.get("default_branch", "main")
        archived = repo_meta.get("archived", False)

        await self.neo4j.upsert_repo({
            "id": repo_id,
            "ecosystem": _detect_ecosystem(repo_meta.get("language", "")),
            "scm": "github",
            "default_branch": branch,
            "team_owner": "",         # TODO: pull from CODEOWNERS or team API
            "tier": "standard",
            "archived": archived,
        })

        if archived:
            return

        for filename in MANIFEST_FILENAMES:
            content = await self.fetch_manifest(client, repo_id, filename, branch)
            if content is None:
                continue

            deps = parse_manifest(filename, content)
            for dep in deps:
                if dep.is_dev:
                    continue   # skip dev deps by default
                pkg_id = dep.pkg_id()
                is_internal = self._is_internal(dep.name)

                await self.neo4j.upsert_package({
                    "id": pkg_id,
                    "registry": dep.ecosystem,
                    "is_internal": is_internal,
                    "name": dep.name,
                    "version": dep.version_constraint,
                })
                await self.neo4j.upsert_depends_on(
                    repo_id, pkg_id, dep.version_constraint, dep.is_dev
                )

                # If internal, link to the repo that publishes it
                if is_internal:
                    # Pkg name → repo name heuristic (org/pkg-name pattern)
                    publisher_repo = _guess_publisher_repo(dep.name, settings.org_scm_namespace)
                    if publisher_repo:
                        await self.neo4j.upsert_publishes(publisher_repo, pkg_id)

            logger.debug("Crawled %s/%s: %d deps", repo_id, filename, len(deps))

    # ── Full org crawl ────────────────────────────────────────────

    async def crawl_org(self) -> int:
        async with httpx.AsyncClient(timeout=30) as client:
            repos = await self.list_org_repos(client)
            logger.info("Crawling %d repos in %s", len(repos), settings.org_scm_namespace)

            # Crawl in batches of 10 to avoid rate limits
            for i in range(0, len(repos), 10):
                batch = repos[i:i + 10]
                await asyncio.gather(*[self.crawl_repo(client, r) for r in batch])
                await asyncio.sleep(0.5)   # gentle rate limiting

            return len(repos)


def _detect_ecosystem(language: str) -> str:
    mapping = {
        "JavaScript": "npm", "TypeScript": "npm",
        "Java": "maven", "Kotlin": "maven", "Scala": "maven",
        "Python": "pip",
        "Go": "go",
        "Rust": "cargo",
        "Ruby": "gem",
    }
    return mapping.get(language, "unknown")


def _guess_publisher_repo(pkg_name: str, org: str) -> str | None:
    """
    Heuristic: internal package 'com.bank:commons-security'
    likely lives at '{org}/commons-security'.
    """
    parts = pkg_name.split(":")
    if len(parts) == 2:
        return f"{org}/{parts[1]}"
    if "/" in pkg_name:
        return pkg_name   # already org/repo format (Go, npm scoped)
    return None
