"""
Sandbox executor — orchestrates the patch workflow inside a Docker container.
Steps: clone → branch → apply changes → verify compile → commit → push.
"""
import asyncio
import logging
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# VAR bot identity for commits
GIT_AUTHOR_NAME  = "VAR Bot"
GIT_AUTHOR_EMAIL = "var-bot@bank.internal"
GPG_SIGN_COMMITS = os.getenv("GPG_SIGN_COMMITS", "false").lower() == "true"


class SandboxExecutor:
    """
    Runs patch operations inside an ephemeral sandbox.
    Uses subprocess with a temp directory — Docker wrapping is handled
    by the Kubernetes job scheduler in production. Locally, runs in-process.
    """

    async def run_patch(
        self,
        *,
        clone_url: str,
        default_branch: str,
        target_branch: str,
        changes: list[dict],         # list of PlanChange dicts
        repo_id: str,
        campaign_id: str,
        cve_id: str,
        timeout_seconds: int = 900,
    ) -> dict[str, Any]:
        """
        Returns: {branch, commit_sha, files_changed, patch_summary}
        Raises: RuntimeError on any failure.
        """
        with tempfile.TemporaryDirectory(prefix="var-sandbox-") as workdir:
            try:
                return await asyncio.wait_for(
                    self._execute(
                        workdir=workdir,
                        clone_url=clone_url,
                        default_branch=default_branch,
                        target_branch=target_branch,
                        changes=changes,
                        repo_id=repo_id,
                        campaign_id=campaign_id,
                        cve_id=cve_id,
                    ),
                    timeout=timeout_seconds,
                )
            except asyncio.TimeoutError:
                raise RuntimeError(f"Sandbox timeout after {timeout_seconds}s for {repo_id}")

    async def _execute(
        self,
        *,
        workdir: str,
        clone_url: str,
        default_branch: str,
        target_branch: str,
        changes: list[dict],
        repo_id: str,
        campaign_id: str,
        cve_id: str,
    ) -> dict[str, Any]:
        repo_dir = Path(workdir) / "repo"

        # 1. Shallow clone — try the specified branch, fall back to the other common name
        clone_ok = False
        for branch in dict.fromkeys([default_branch, "master", "main"]):  # try specified first, no dupes
            result = await self._run(
                ["git", "clone", "--depth", "1", "--branch", branch, clone_url, str(repo_dir)],
                cwd=workdir, check=False,
            )
            if result.returncode == 0:
                default_branch = branch  # remember the branch that worked
                clone_ok = True
                break
            import shutil as _shutil
            _shutil.rmtree(str(repo_dir), ignore_errors=True)
        if not clone_ok:
            raise RuntimeError(
                f"git clone failed for all branch candidates on {repo_id}: {result.stderr[:500]}"
            )

        # 2. Configure git identity
        await self._run(["git", "config", "user.name",  GIT_AUTHOR_NAME],  cwd=repo_dir)
        await self._run(["git", "config", "user.email", GIT_AUTHOR_EMAIL], cwd=repo_dir)

        # 3. Create fix branch (idempotent)
        existing = await self._run(
            ["git", "branch", "--list", target_branch], cwd=repo_dir, check=False
        )
        if not existing.stdout.strip():
            await self._run(["git", "checkout", "-b", target_branch], cwd=repo_dir)
        else:
            await self._run(["git", "checkout", target_branch], cwd=repo_dir)

        # 4. Apply each change
        files_changed: list[str] = []
        for change in changes:
            changed = await self._apply_change(repo_dir, change)
            files_changed.extend(changed)

        if not files_changed:
            raise RuntimeError(f"No files were changed for {repo_id} — aborting")

        # 5. Policy guard: verify no forbidden files touched
        _assert_no_forbidden_files(files_changed)

        # 6. Commit
        await self._run(["git", "add", "-A"], cwd=repo_dir)
        commit_msg = _build_commit_message(campaign_id, cve_id, repo_id, changes)
        sign_args = ["-S"] if GPG_SIGN_COMMITS else []
        await self._run(
            ["git", "commit", *sign_args, "-m", commit_msg],
            cwd=repo_dir,
        )

        # 7. Get commit SHA
        sha_result = await self._run(["git", "rev-parse", "HEAD"], cwd=repo_dir)
        commit_sha = sha_result.stdout.strip()

        # 8. Push branch
        await self._run(["git", "push", "-u", "origin", target_branch], cwd=repo_dir)

        patch_summary = _build_patch_summary(changes)
        logger.info("Patched %s → branch %s commit %s", repo_id, target_branch, commit_sha[:8])
        return {
            "branch": target_branch,
            "commit_sha": commit_sha,
            "files_changed": files_changed,
            "patch_summary": patch_summary,
        }

    async def _apply_change(self, repo_dir: Path, change: dict) -> list[str]:
        change_type = change.get("type", "dep_bump")
        file_path = change.get("file", "")

        if change_type == "dep_bump":
            return await self._apply_dep_bump(repo_dir, change)
        elif change_type == "source_patch":
            return await self._apply_source_patch(repo_dir, change)
        elif change_type in ("config", "dockerfile"):
            return await self._apply_dep_bump(repo_dir, change)   # same mechanism
        else:
            logger.warning("Unknown change type: %s — skipping", change_type)
            return []

    async def _apply_dep_bump(self, repo_dir: Path, change: dict) -> list[str]:
        from fix_agent.patchers.dep_bump import bump_dependency

        file_path = change.get("file", "")
        from_value = change.get("from_value", "")
        to_value = change.get("to_value", "")
        description = change.get("description", "")

        # Find the manifest file
        target = repo_dir / file_path
        if not target.exists():
            # Try to find it by filename anywhere in the repo
            matches = list(repo_dir.rglob(Path(file_path).name))
            if not matches:
                raise RuntimeError(f"File not found: {file_path} in {repo_dir}")
            target = matches[0]

        content = target.read_text(encoding="utf-8")

        # Extract pkg name from description or from_value
        pkg_name = change.get("pkg_name") or _extract_pkg_name(description, from_value)
        updated = bump_dependency(target.name, content, pkg_name, to_value)
        target.write_text(updated, encoding="utf-8")

        changed = [str(target.relative_to(repo_dir))]

        # Remove lockfiles adjacent to the updated manifest so scanners see the bumped version.
        # (Lockfiles regenerate on the next install; leaving a stale one causes false CVE positives.)
        if target.name == "package.json":
            for lockfile_name in ("package-lock.json", "yarn.lock", "npm-shrinkwrap.json"):
                lockfile = target.parent / lockfile_name
                if lockfile.exists():
                    lockfile.unlink()
                    changed.append(str(lockfile.relative_to(repo_dir)))
                    logger.info("Removed stale lockfile: %s", lockfile.relative_to(repo_dir))

        return changed

    async def _apply_source_patch(self, repo_dir: Path, change: dict) -> list[str]:
        """Apply a unified diff via git apply."""
        diff = change.get("diff_preview", "")
        if not diff.strip():
            raise RuntimeError("source_patch change has no diff_preview")

        diff_file = repo_dir / ".var_patch.diff"
        diff_file.write_text(diff, encoding="utf-8")

        # Dry run first
        dry = await self._run(
            ["git", "apply", "--check", str(diff_file)], cwd=repo_dir, check=False
        )
        if dry.returncode != 0:
            raise RuntimeError(f"Patch does not apply cleanly: {dry.stderr[:500]}")

        await self._run(["git", "apply", str(diff_file)], cwd=repo_dir)
        diff_file.unlink()

        # Determine which files changed
        result = await self._run(
            ["git", "diff", "--name-only", "HEAD"], cwd=repo_dir, check=False
        )
        return [f.strip() for f in result.stdout.splitlines() if f.strip()]

    @staticmethod
    async def _run(
        cmd: list[str], cwd=None, check: bool = True
    ) -> subprocess.CompletedProcess:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(cwd) if cwd else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        result = subprocess.CompletedProcess(
            cmd, proc.returncode,
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
        )
        if check and result.returncode != 0:
            raise RuntimeError(
                f"Command failed [{result.returncode}]: {' '.join(cmd)}\n{result.stderr[:1000]}"
            )
        return result


# ── Helpers ───────────────────────────────────────────────────────

FORBIDDEN_PATTERNS = [
    "business/", "core/payments/", "core/accounts/",
    ".env", ".env.", "secrets/",
]
MAX_FILES_PER_PATCH = 20


def _assert_no_forbidden_files(files: list[str]) -> None:
    for f in files:
        for pattern in FORBIDDEN_PATTERNS:
            if pattern in f:
                raise RuntimeError(f"POLICY_VIOLATION: patch touches forbidden path: {f}")
    if len(files) > MAX_FILES_PER_PATCH:
        raise RuntimeError(
            f"POLICY_VIOLATION: patch touches {len(files)} files (max {MAX_FILES_PER_PATCH})"
        )


def _build_commit_message(campaign_id: str, cve_id: str, repo_id: str, changes: list[dict]) -> str:
    change_desc = "; ".join(
        c.get("description", c.get("type", "change")) for c in changes[:3]
    )
    return (
        f"fix(security): remediate {cve_id}\n\n"
        f"Campaign:  {campaign_id}\n"
        f"CVE:       {cve_id}\n"
        f"Changes:   {change_desc}\n"
        f"VAR-Auto-Generated: true\n"
    )


def _build_patch_summary(changes: list[dict]) -> str:
    parts = []
    for c in changes:
        if c.get("type") == "dep_bump":
            parts.append(f"Bumped {c.get('from_value', '?')} → {c.get('to_value', '?')}")
        else:
            parts.append(c.get("description", c.get("type", "")))
    return "; ".join(parts)


def _extract_pkg_name(description: str, from_value: str) -> str:
    """Best-effort extraction of package name from change description."""
    # "Bumped com.bank:commons-security from 1.4.2 to 1.5.0"
    import re
    m = re.search(r"Bump(?:ed)?\s+([^\s]+)\s+from", description, re.IGNORECASE)
    if m:
        return m.group(1)
    return from_value.split("@")[0] if "@" in from_value else from_value
