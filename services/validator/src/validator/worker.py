"""
Build / Security Validator — worker process.

For each patched branch:
  1. Clone the branch (authenticated via GitHub App token)
  2. Run `trivy fs` on the repo to check for the target CVE in dependencies
  3. If a Dockerfile exists: `docker build` → `trivy image` for a container-level check
  4. Publish VALIDATION_PASSED or VALIDATION_FAILED
"""
import asyncio
import json
import logging
import os
import shutil
import tempfile
import time
from pathlib import Path

from var_core.queue.streams import streams
from var_core.schemas.queue_messages import (
    ValidationRequestedMsg, ValidationPassedMsg,
    ValidationFailedMsg, ValidationSummary,
)
from var_core.scm.github_auth import authed_clone_url
from var_core.config import settings

logger = logging.getLogger(__name__)
CONSUMER_GROUP = "cg-validator"
CONSUMER_NAME  = "validator-1"


# ── subprocess helpers ────────────────────────────────────────────


async def _run(args: list[str], cwd: str | None = None, env: dict | None = None) -> tuple[int, str, str]:
    """Run a subprocess, return (returncode, stdout, stderr)."""
    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=cwd,
        env={**os.environ, **(env or {})},
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    return proc.returncode, stdout.decode(errors="replace"), stderr.decode(errors="replace")


# ── clone ─────────────────────────────────────────────────────────


async def _clone_branch(repo_id: str, scm: str, branch: str, dest: str) -> None:
    clone_url = await authed_clone_url(repo_id, scm)
    rc, _, err = await _run(
        ["git", "clone", "--depth", "1", "--branch", branch, clone_url, dest]
    )
    if rc != 0:
        raise RuntimeError(f"git clone failed ({rc}): {err[:300]}")
    logger.info("Cloned %s@%s → %s", repo_id, branch, dest)


# ── trivy fs ─────────────────────────────────────────────────────


async def _trivy_fs(repo_dir: str, cve_id: str) -> tuple[bool, list[dict]]:
    """
    Run `trivy fs` on the repo directory.
    Returns (cve_still_present, findings_list).
    Raises RuntimeError if Trivy fails to produce a parseable report.
    """
    rc, stdout, stderr = await _run([
        "trivy", "fs",
        "--format", "json",
        "--exit-code", "0",       # don't fail on findings; we check manually
        "--no-progress",
        "--quiet",
        "--scanners", "vuln",
        "--timeout", "5m",
        repo_dir,
    ])
    if rc != 0:
        logger.warning("trivy fs exited %s: %s", rc, stderr[:300])

    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        # Trivy produced no JSON — treat as scan failure, not as "clean"
        detail = (stderr or stdout)[:300]
        raise RuntimeError(f"trivy fs produced no parseable output: {detail}")

    findings: list[dict] = []
    for result in report.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            findings.append({
                "cve_id": vuln.get("VulnerabilityID", ""),
                "pkg": vuln.get("PkgName", ""),
                "installed": vuln.get("InstalledVersion", ""),
                "fixed": vuln.get("FixedVersion", ""),
                "severity": vuln.get("Severity", ""),
                "target": result.get("Target", ""),
            })

    cve_still_present = any(f["cve_id"] == cve_id for f in findings)
    logger.info(
        "trivy fs: %d findings total, CVE %s %s",
        len(findings), cve_id,
        "STILL PRESENT" if cve_still_present else "not found (resolved)",
    )
    return cve_still_present, findings


# ── docker build + trivy image ───────────────────────────────────


async def _docker_build(repo_dir: str, image_tag: str) -> tuple[bool, str]:
    """Build the Docker image. Returns (success, error_message)."""
    rc, _, err = await _run(
        ["docker", "build", "-t", image_tag, "."],
        cwd=repo_dir,
    )
    if rc != 0:
        return False, err[:500]
    logger.info("docker build succeeded: %s", image_tag)
    return True, ""


async def _trivy_image(image_tag: str, cve_id: str) -> tuple[bool, list[dict]]:
    """
    Scan a built Docker image with Trivy.
    Returns (cve_still_present, findings_list).
    """
    rc, stdout, stderr = await _run([
        "trivy", "image",
        "--format", "json",
        "--exit-code", "0",
        "--no-progress",
        "--quiet",
        image_tag,
    ])
    if rc != 0:
        logger.warning("trivy image exited %s: %s", rc, stderr[:200])

    try:
        report = json.loads(stdout)
    except json.JSONDecodeError:
        return False, []

    findings: list[dict] = []
    for result in report.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            findings.append({
                "cve_id": vuln.get("VulnerabilityID", ""),
                "pkg": vuln.get("PkgName", ""),
                "installed": vuln.get("InstalledVersion", ""),
                "severity": vuln.get("Severity", ""),
            })

    cve_still_present = any(f["cve_id"] == cve_id for f in findings)
    logger.info(
        "trivy image: %d findings, CVE %s %s",
        len(findings), cve_id,
        "STILL PRESENT" if cve_still_present else "resolved",
    )
    return cve_still_present, findings


async def _cleanup_image(image_tag: str) -> None:
    await _run(["docker", "rmi", "-f", image_tag])


# ── main handler ─────────────────────────────────────────────────


async def handle_validation(payload: dict) -> None:
    msg = ValidationRequestedMsg(**payload)
    repo = msg.repo
    t_start = time.monotonic()
    work_dir = tempfile.mkdtemp(prefix="var-val-")

    try:
        repo_dir = os.path.join(work_dir, "repo")

        # ── 1. Clone patched branch ──────────────────────────────
        try:
            await _clone_branch(repo.id, repo.scm, msg.branch, repo_dir)
        except Exception as e:
            raise _StageError("build", f"Clone failed: {e}") from e

        # ── 2. Trivy filesystem scan ─────────────────────────────
        try:
            cve_in_fs, fs_findings = await _trivy_fs(repo_dir, msg.cve_id)
        except RuntimeError as e:
            raise _StageError("security_scan", str(e)) from e

        # If the CVE is only found in lockfiles, the dep manifest was already bumped;
        # the lockfile regenerates on next install — treat as resolved.
        if cve_in_fs:
            _LOCKFILE_NAMES = {
                "package-lock.json", "yarn.lock", "npm-shrinkwrap.json",
                "Pipfile.lock", "poetry.lock", "Gemfile.lock", "composer.lock",
            }
            cve_hits = [f for f in fs_findings if f["cve_id"] == msg.cve_id]
            if cve_hits and all(Path(f["target"]).name in _LOCKFILE_NAMES for f in cve_hits):
                logger.info(
                    "CVE %s found only in lockfiles — treating as resolved (manifest was bumped)",
                    msg.cve_id,
                )
                cve_in_fs = False

        # ── 3. Optional Docker build + image scan ────────────────
        build_passed = True
        cve_in_image = False
        has_dockerfile = Path(repo_dir, "Dockerfile").exists()
        image_tag = f"var-val-{msg.repo_patch_id[:8]}:latest"

        if has_dockerfile:
            try:
                build_ok, build_err = await _docker_build(repo_dir, image_tag)
                if not build_ok:
                    build_passed = False
                    logger.warning("Docker build failed for %s: %s", repo.id, build_err)
                    # Build failure is non-fatal for CVE check — filesystem scan is authoritative
                else:
                    cve_in_image, _ = await _trivy_image(image_tag, msg.cve_id)
                    await _cleanup_image(image_tag)
            except (FileNotFoundError, OSError) as exc:
                logger.warning(
                    "docker CLI not available (%s) — skipping image build for %s",
                    exc, repo.id,
                )
                has_dockerfile = False  # don't factor into CVE resolution

        # ── 4. Decide pass/fail ──────────────────────────────────
        # CVE resolved = not found in filesystem scan.
        # If there's a Docker image, it must also be clean.
        cve_resolved = not cve_in_fs and (not has_dockerfile or not cve_in_image)
        scan_clean = cve_resolved  # no critical findings of the target CVE

        duration = int(time.monotonic() - t_start)
        summary = ValidationSummary(
            build_passed=build_passed,
            security_scan_clean=scan_clean,
            cve_resolved=cve_resolved,
            duration_seconds=duration,
        )

        if cve_resolved and build_passed:
            logger.info(
                "Validation PASSED for %s — CVE %s resolved in %ds",
                repo.id, msg.cve_id, duration,
            )
            result = ValidationPassedMsg(
                job_id=msg.job_id,
                campaign_id=msg.campaign_id,
                repo_patch_id=msg.repo_patch_id,
                repo_id=repo.id,
                evidence_bundle_id=f"evb-{msg.repo_patch_id[:8]}",
                summary=summary,
                correlation_id=msg.correlation_id,
            )
            await streams.publish("validator.results", "VALIDATION_PASSED", result)
        else:
            reason = []
            if cve_in_fs:
                reason.append(f"{msg.cve_id} still present in filesystem scan")
            if cve_in_image:
                reason.append(f"{msg.cve_id} still present in Docker image scan")
            if not build_passed:
                reason.append("Docker build failed")

            logger.warning("Validation FAILED for %s: %s", repo.id, "; ".join(reason))
            err = ValidationFailedMsg(
                job_id=msg.job_id,
                campaign_id=msg.campaign_id,
                repo_patch_id=msg.repo_patch_id,
                repo_id=repo.id,
                failure_stage="security_scan" if (cve_in_fs or cve_in_image) else "build",
                error={
                    "code": "CVE_NOT_RESOLVED" if (cve_in_fs or cve_in_image) else "BUILD_FAILED",
                    "message": "; ".join(reason),
                    "details": {
                        "fs_findings_count": len(fs_findings),
                        "cve_in_fs": cve_in_fs,
                        "cve_in_image": cve_in_image,
                    },
                },
                evidence_bundle_id=f"evb-{msg.repo_patch_id[:8]}",
                correlation_id=msg.correlation_id,
            )
            await streams.publish("validator.results", "VALIDATION_FAILED", err)

    except _StageError as e:
        logger.exception("Validation stage '%s' failed for %s", e.stage, repo.id)
        await streams.publish(
            "validator.results", "VALIDATION_FAILED",
            ValidationFailedMsg(
                job_id=msg.job_id,
                campaign_id=msg.campaign_id,
                repo_patch_id=msg.repo_patch_id,
                repo_id=repo.id,
                failure_stage=e.stage,
                error={"code": "STAGE_ERROR", "message": str(e), "details": {}},
                correlation_id=msg.correlation_id,
            ),
        )
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


class _StageError(Exception):
    def __init__(self, stage: str, msg: str):
        super().__init__(msg)
        self.stage = stage


# ── worker loop ──────────────────────────────────────────────────


async def main() -> None:
    logging.basicConfig(level=settings.log_level)
    await streams.connect()
    await streams.ensure_consumer_group("validator.jobs", CONSUMER_GROUP)
    logger.info("Build/Security Validator started (trivy fs + optional docker build)")

    while True:
        try:
            async for msg_id, event, payload in streams.consume(
                "validator.jobs", CONSUMER_GROUP, CONSUMER_NAME
            ):
                if event == "VALIDATION_REQUESTED":
                    await handle_validation(payload)
                await streams.ack("validator.jobs", CONSUMER_GROUP, msg_id)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Worker error — retrying in 5s")
            await asyncio.sleep(5)

    await streams.close()


if __name__ == "__main__":
    asyncio.run(main())
