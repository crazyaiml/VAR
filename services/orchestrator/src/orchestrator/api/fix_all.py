"""
Fix-All runner — applies every vulnerability fix from a scan in a single branch + PR per repo.

Uses only the GitHub Contents API (no subprocess/git clone) so it runs safely inside
the orchestrator container. Skips any vulnerability it can't handle rather than failing.
"""
import asyncio
import json
import logging
import re
from base64 import b64decode, b64encode
from datetime import datetime

import httpx
from sqlalchemy import select

from var_core.db.session import AsyncSessionLocal
from var_core.db.models import ScanModel, CampaignModel
from var_core.scm.github_auth import get_installation_token

logger = logging.getLogger(__name__)

GITHUB_API = "https://api.github.com"

# Ecosystem → preferred manifest filenames (ordered by preference)
ECOSYSTEM_MANIFESTS: dict[str, list[str]] = {
    "npm":    ["package.json"],
    "pip":    ["requirements.txt", "pyproject.toml", "setup.py"],
    "maven":  ["pom.xml"],
    "go":     ["go.mod"],
    "cargo":  ["Cargo.toml"],
}
ALL_MANIFESTS = ["package.json", "requirements.txt", "pyproject.toml", "pom.xml",
                 "go.mod", "Cargo.toml", "setup.py", "setup.cfg"]


# ── GitHub API helpers ────────────────────────────────────────────────

async def _gh_headers() -> dict:
    tok = await get_installation_token()
    return {"Authorization": f"Bearer {tok.token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


async def _get_default_branch(client: httpx.AsyncClient, repo_id: str) -> str:
    r = await client.get(f"{GITHUB_API}/repos/{repo_id}", headers=await _gh_headers())
    return r.json().get("default_branch", "main") if r.status_code == 200 else "main"


async def _create_branch(client: httpx.AsyncClient, repo_id: str, branch: str, from_branch: str) -> bool:
    headers = await _gh_headers()
    # Get base branch SHA
    r = await client.get(f"{GITHUB_API}/repos/{repo_id}/git/refs/heads/{from_branch}", headers=headers)
    if r.status_code != 200:
        return False
    sha = r.json()["object"]["sha"]
    # Create the new branch
    r2 = await client.post(f"{GITHUB_API}/repos/{repo_id}/git/refs", headers=headers,
                           json={"ref": f"refs/heads/{branch}", "sha": sha})
    return r2.status_code in (201, 422)  # 422 = already exists, that's fine


async def _get_file(client: httpx.AsyncClient, repo_id: str, path: str, branch: str) -> tuple[str, str] | None:
    """Return (content, sha) or None."""
    r = await client.get(f"{GITHUB_API}/repos/{repo_id}/contents/{path}",
                         params={"ref": branch}, headers=await _gh_headers())
    if r.status_code != 200:
        return None
    data = r.json()
    if data.get("encoding") != "base64":
        return None
    return b64decode(data["content"]).decode("utf-8", errors="replace"), data["sha"]


async def _put_file(client: httpx.AsyncClient, repo_id: str, path: str, branch: str,
                    content: str, sha: str, message: str) -> bool:
    r = await client.put(
        f"{GITHUB_API}/repos/{repo_id}/contents/{path}",
        headers=await _gh_headers(),
        json={"message": message, "content": b64encode(content.encode()).decode(),
              "sha": sha, "branch": branch},
    )
    return r.status_code in (200, 201)


async def _find_manifest(client: httpx.AsyncClient, repo_id: str, branch: str,
                         ecosystem: str) -> tuple[str, str, str] | None:
    """Find (path, content, sha) for the most relevant manifest for this ecosystem."""
    preferred = ECOSYSTEM_MANIFESTS.get(ecosystem.lower(), [])
    ordered = [*preferred, *(f for f in ALL_MANIFESTS if f not in preferred)]

    # Try root level first
    for fname in ordered:
        result = await _get_file(client, repo_id, fname, branch)
        if result:
            return fname, result[0], result[1]

    # Full tree search for preferred manifest in subdirectories
    if preferred:
        r = await client.get(f"{GITHUB_API}/repos/{repo_id}/git/trees/{branch}",
                             params={"recursive": "1"}, headers=await _gh_headers())
        if r.status_code == 200:
            tree = r.json().get("tree", [])
            for target in preferred:
                candidates = sorted(
                    [item["path"] for item in tree
                     if item.get("type") == "blob" and
                     (item["path"] == target or item["path"].endswith("/" + target))],
                    key=lambda p: p.count("/"),
                )
                for path in candidates:
                    result = await _get_file(client, repo_id, path, branch)
                    if result:
                        return path, result[0], result[1]
    return None


async def _create_pr(client: httpx.AsyncClient, repo_id: str, branch: str,
                     base_branch: str, title: str, body: str) -> str | None:
    headers = await _gh_headers()
    r = await client.post(f"{GITHUB_API}/repos/{repo_id}/pulls", headers=headers,
                          json={"title": title, "body": body, "head": branch,
                                "base": base_branch, "draft": False})
    if r.status_code == 201:
        return r.json()["html_url"]
    if r.status_code == 422:
        errors = r.json().get("errors", [])
        # PR already exists
        if any("pull request already exists" in str(e).lower() for e in errors):
            lr = await client.get(f"{GITHUB_API}/repos/{repo_id}/pulls", headers=headers,
                                  params={"head": f"{repo_id.split('/')[0]}:{branch}", "state": "open"})
            prs = lr.json() if lr.status_code == 200 else []
            return prs[0]["html_url"] if prs else None
        # Wrong base branch — detect actual and retry
        if any(isinstance(e, dict) and e.get("field") == "base" for e in errors):
            rr = await client.get(f"{GITHUB_API}/repos/{repo_id}", headers=headers)
            actual = rr.json().get("default_branch", base_branch) if rr.status_code == 200 else base_branch
            if actual != base_branch:
                r2 = await client.post(f"{GITHUB_API}/repos/{repo_id}/pulls", headers=headers,
                                       json={"title": title, "body": body, "head": branch,
                                             "base": actual, "draft": False})
                if r2.status_code == 201:
                    return r2.json()["html_url"]
    return None


# ── Dep bump helpers ──────────────────────────────────────────────────

def _bump_package_json(content: str, pkg_name: str, new_version: str) -> str:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return content
    changed = False
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        if pkg_name in data.get(section, {}):
            data[section][pkg_name] = new_version
            changed = True
    return (json.dumps(data, indent=2) + "\n") if changed else content


def _bump_requirements_txt(content: str, pkg_name: str, new_version: str) -> str:
    lines = content.splitlines(keepends=True)
    result = []
    changed = False
    for line in lines:
        if re.match(rf"^\s*{re.escape(pkg_name)}\s*[=><~!]", line, re.IGNORECASE):
            result.append(f"{pkg_name}=={new_version}\n")
            changed = True
        else:
            result.append(line)
    return "".join(result) if changed else content


def _apply_bump(manifest_name: str, content: str, pkg_name: str, new_version: str) -> str:
    fname = manifest_name.split("/")[-1]
    if fname == "package.json":
        return _bump_package_json(content, pkg_name, new_version)
    if fname in ("requirements.txt", "setup.cfg"):
        return _bump_requirements_txt(content, pkg_name, new_version)
    return content


# ── Main fix-all runner ───────────────────────────────────────────────

def _parse_repo_path(repo_url: str) -> str:
    """'github.com/org/repo' or 'org/repo' → 'org/repo'"""
    url = repo_url.strip().rstrip("/")
    parts = url.split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else url


async def _update_scan(scan_id: str, status: str, result: dict) -> None:
    async with AsyncSessionLocal() as db:
        scan = await db.get(ScanModel, scan_id)
        if scan:
            scan.fix_all_status = status
            scan.fix_all_result = result
            scan.updated_at = datetime.utcnow()
            await db.commit()


async def run_fix_all(scan_id: str) -> None:
    """
    Background task. For each vulnerability in the scan:
      - Find the manifest file in the repo
      - Apply the version bump
      - Commit via GitHub Contents API (single branch per repo)
    Then open one PR per repo listing all fixes.
    Skips anything that errors rather than aborting.
    """
    await _update_scan(scan_id, "running", {"started_at": datetime.utcnow().isoformat()})

    async with AsyncSessionLocal() as db:
        scan = await db.get(ScanModel, scan_id)
        if not scan:
            await _update_scan(scan_id, "failed", {"error": "Scan not found"})
            return

        campaign_ids = [c["campaign_id"] for c in (scan.result_campaigns or [])]
        campaigns: list[CampaignModel] = []
        for cid in campaign_ids:
            camp = await db.get(CampaignModel, cid)
            if camp:
                campaigns.append(camp)

    if not campaigns:
        await _update_scan(scan_id, "completed", {"message": "No campaigns to fix", "prs": []})
        return

    repo_id = _parse_repo_path(scan.repo_url)
    fix_branch = f"var/scan-{scan_id[:8]}/fix-all"

    # Build fix list: [{cve_id, ecosystem, name, new_version}]
    fixes = []
    for camp in campaigns:
        pkg = camp.affected_package or {}
        name = pkg.get("name", "")
        new_ver = pkg.get("fixed_version", "")
        ecosystem = pkg.get("ecosystem", "")
        if name and new_ver:
            fixes.append({"cve_id": camp.cve_id, "ecosystem": ecosystem,
                          "name": name, "new_version": new_ver})

    if not fixes:
        await _update_scan(scan_id, "completed",
                           {"message": "No fixable vulnerabilities (missing fixed_version)", "prs": []})
        return

    skipped: list[dict] = []
    applied: list[dict] = []
    pr_urls: list[str] = []

    async with httpx.AsyncClient(timeout=30) as client:
        default_branch = await _get_default_branch(client, repo_id)

        # Create fix branch
        branch_ok = await _create_branch(client, repo_id, fix_branch, default_branch)
        if not branch_ok:
            await _update_scan(scan_id, "failed",
                               {"error": f"Could not create branch {fix_branch} from {default_branch}"})
            return

        # Group fixes by manifest file so we apply them all before committing
        # manifest_path → {content, sha, [fix, ...]}
        manifest_state: dict[str, dict] = {}

        for fix in fixes:
            ecosystem = fix["ecosystem"]
            pkg_name = fix["name"]
            new_ver = fix["new_version"]

            # Find the manifest for this ecosystem
            manifest = await _find_manifest(client, repo_id, default_branch, ecosystem)
            if not manifest:
                skipped.append({"cve_id": fix["cve_id"], "reason": f"No manifest found for {ecosystem}"})
                logger.info("Fix-all: skipping %s — no manifest for ecosystem %s", fix["cve_id"], ecosystem)
                continue

            path, content, sha = manifest

            # Apply bump in memory (accumulate multiple bumps on same file)
            if path not in manifest_state:
                manifest_state[path] = {"content": content, "sha": sha, "fixes": []}
            new_content = _apply_bump(path, manifest_state[path]["content"], pkg_name, new_ver)
            if new_content == manifest_state[path]["content"]:
                skipped.append({"cve_id": fix["cve_id"],
                                "reason": f"{pkg_name} not found in {path}"})
                logger.info("Fix-all: skipping %s — %s not found in %s", fix["cve_id"], pkg_name, path)
                continue

            manifest_state[path]["content"] = new_content
            manifest_state[path]["fixes"].append(fix)
            applied.append({"cve_id": fix["cve_id"], "file": path,
                            "pkg": pkg_name, "version": new_ver})

        if not applied:
            await _update_scan(scan_id, "completed",
                               {"message": "All fixes skipped", "skipped": skipped, "prs": []})
            return

        # Commit each modified manifest file
        commit_errors: list[str] = []
        for path, state in manifest_state.items():
            if not state["fixes"]:
                continue
            cve_list = ", ".join(f["cve_id"] for f in state["fixes"])
            msg = (f"fix(security): bump vulnerable deps via VAR fix-all\n\n"
                   f"Scan: {scan_id}\n"
                   f"CVEs: {cve_list}\n"
                   f"VAR-Auto-Generated: true\n")
            ok = await _put_file(client, repo_id, path, fix_branch, state["content"], state["sha"], msg)
            if not ok:
                commit_errors.append(f"Failed to commit {path}")
                logger.warning("Fix-all: failed to commit %s for scan %s", path, scan_id)

        if commit_errors and not pr_urls:
            # All commits failed
            await _update_scan(scan_id, "failed",
                               {"error": "; ".join(commit_errors), "applied": applied, "skipped": skipped})
            return

        # Build PR body
        pr_body = _build_pr_body(scan_id, scan.repo_url, applied, skipped)
        pr_title = f"fix(security): remediate {len(applied)} vulnerabilities [VAR scan-{scan_id[:8]}]"

        pr_url = await _create_pr(client, repo_id, fix_branch, default_branch, pr_title, pr_body)
        if pr_url:
            pr_urls.append(pr_url)
            logger.info("Fix-all: PR created for %s → %s", repo_id, pr_url)
        else:
            logger.warning("Fix-all: PR creation failed for %s", repo_id)

    result = {
        "repo_id": repo_id,
        "branch": fix_branch,
        "prs": pr_urls,
        "applied": applied,
        "skipped": skipped,
        "completed_at": datetime.utcnow().isoformat(),
    }
    await _update_scan(scan_id, "completed" if pr_urls else "failed", result)


def _build_pr_body(scan_id: str, repo_url: str, applied: list[dict], skipped: list[dict]) -> str:
    lines = [
        "## VAR Security Fix — All Issues",
        "",
        f"**Scan:** `{scan_id}`  ",
        f"**Repository:** `{repo_url}`  ",
        f"**Applied:** {len(applied)} fixes  ",
        f"**Skipped:** {len(skipped)} (see below)",
        "",
        "### Fixes Applied",
    ]
    for fix in applied:
        lines.append(f"- **{fix['cve_id']}** — `{fix['pkg']}` → `{fix['version']}` in `{fix['file']}`")

    if skipped:
        lines += ["", "### Skipped"]
        for s in skipped:
            lines.append(f"- **{s['cve_id']}** — {s['reason']}")

    lines += ["", "_Generated by VAR (Vulnerability Analysis & Remediation) — Fix All_"]
    return "\n".join(lines)
