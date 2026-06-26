"""
Scan runner — clones a repo, executes Trivy or Snyk, then calls the orchestrator
ingest endpoint to normalise findings and auto-create campaigns.
"""
import asyncio
import json
import logging
import os
import shutil
import tempfile
from datetime import datetime

import httpx

from var_core.config import settings
from var_core.db.session import AsyncSessionLocal
from var_core.db.models import ScanModel, IntegrationSettingsModel
from var_core.queue.streams import streams
from var_core.schemas.queue_messages import ScanJobMsg, ScanCompletedMsg, ScanFailedMsg

logger = logging.getLogger(__name__)

# Internal URL for the orchestrator (within Docker network)
ORCHESTRATOR_URL = os.getenv("ORCHESTRATOR_INTERNAL_URL", "http://orchestrator:8000")


async def handle_scan_job(msg: ScanJobMsg) -> None:
    """Entry point called by the worker for each SCAN_REQUESTED message."""
    logger.info("Starting %s scan for %s [%s]", msg.scanner, msg.repo_url, msg.scan_id)

    await _set_status(msg.scan_id, "running")
    try:
        result = await _run(msg)
        await _set_status(msg.scan_id, "completed",
                          vulns_found=result["vulns_found"],
                          campaigns_created=result["campaigns_created"],
                          result_campaigns=result["campaigns"])
        await streams.publish("scan.results", "SCAN_COMPLETED", ScanCompletedMsg(
            scan_id=msg.scan_id,
            vulns_found=result["vulns_found"],
            campaigns_created=result["campaigns_created"],
            campaigns=result["campaigns"],
        ))
        logger.info("Scan %s completed: %d vulns, %d campaigns",
                    msg.scan_id, result["vulns_found"], result["campaigns_created"])
    except Exception as exc:
        logger.exception("Scan %s failed", msg.scan_id)
        error_msg = str(exc)
        await _set_status(msg.scan_id, "failed", error=error_msg)
        await streams.publish("scan.results", "SCAN_FAILED", ScanFailedMsg(
            scan_id=msg.scan_id,
            error=error_msg,
        ))


def _trivy_found_nothing(report: dict) -> bool:
    """True when Trivy ran OK but detected zero language package files."""
    return not any(r.get("Vulnerabilities") for r in report.get("Results", []))


async def _run_pip_audit(workdir: str) -> dict | None:
    """
    Install repo deps into a temp venv then run pip-audit on the installed packages.
    Returns a trivy-compatible Results dict, or None if no requirements found / nothing vulnerable.
    """
    import pathlib, sys
    req_files = list(pathlib.Path(workdir).rglob("requirements*.txt"))
    if not req_files:
        return None

    req_path = str(req_files[0])
    venv_dir = os.path.join(workdir, ".pip-audit-venv")

    # Create venv
    create = await asyncio.create_subprocess_exec(
        sys.executable, "-m", "venv", venv_dir,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.wait_for(create.communicate(), timeout=30)

    pip_bin       = os.path.join(venv_dir, "bin", "pip")
    python_bin    = os.path.join(venv_dir, "bin", "python")

    # Install packages (ignore failures for packages that need system libs)
    install = await asyncio.create_subprocess_exec(
        pip_bin, "install", "-r", req_path, "-q",
        "--ignore-installed", "--no-cache-dir",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.wait_for(install.communicate(), timeout=180)

    # Install pip-audit into the venv and run it
    install_audit = await asyncio.create_subprocess_exec(
        pip_bin, "install", "pip-audit", "-q",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.wait_for(install_audit.communicate(), timeout=60)

    # Collect the package names from requirements.txt to filter pip-audit output
    req_pkg_names: set[str] = set()
    try:
        with open(req_path) as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    import re as _re
                    m = _re.match(r"^([A-Za-z0-9_\-\.]+)", line)
                    if m:
                        req_pkg_names.add(m.group(1).lower().replace("-", "_"))
    except OSError:
        pass

    # Get the installed versions via pip freeze (more reliable than pip-audit dep list)
    freeze_proc = await asyncio.create_subprocess_exec(
        pip_bin, "freeze",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    freeze_out, _ = await asyncio.wait_for(freeze_proc.communicate(), timeout=30)
    installed_pkgs: set[str] = set()
    for line in freeze_out.decode().splitlines():
        if "==" in line:
            installed_pkgs.add(line.split("==")[0].lower().replace("-", "_"))

    # Only audit packages that came from requirements.txt
    pkgs_to_audit = req_pkg_names & installed_pkgs
    if not pkgs_to_audit:
        return None

    audit_bin = os.path.join(venv_dir, "bin", "pip-audit")
    proc = await asyncio.create_subprocess_exec(
        audit_bin, "--format", "json", "--progress-spinner", "off",
        "--skip-editable",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=120)
    raw = stdout.decode().strip()
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None

    vulns = []
    for dep in data.get("dependencies", []):
        # Only include vulns from packages that were in requirements.txt
        dep_name_key = dep["name"].lower().replace("-", "_")
        if dep_name_key not in pkgs_to_audit:
            continue
        for v in dep.get("vulns", []):
            aliases = v.get("aliases", [])
            cve_id = next((a for a in aliases if a.startswith("CVE-")), v.get("id", ""))
            if not cve_id:
                continue
            fix_versions = v.get("fix_versions", [])
            vulns.append({
                "VulnerabilityID": cve_id,
                "PkgName": dep["name"],
                "InstalledVersion": dep.get("version", ""),
                "FixedVersion": fix_versions[0] if fix_versions else "",
                "Severity": "UNKNOWN",
                "Title": v.get("description", cve_id)[:120],
                "Description": v.get("description", ""),
                "References": [],
                "CVSS": {},
            })

    if not vulns:
        return None

    logger.info("pip-audit found %d vulns in %s", len(vulns), req_path)
    return {
        "SchemaVersion": 2,
        "Results": [{
            "Target": req_path,
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": vulns,
        }],
    }


def _snyk_dep_error(report: dict | list) -> bool:
    """Return True when Snyk couldn't resolve dependencies (needs packages installed)."""
    if isinstance(report, list):
        return bool(report) and all(_snyk_dep_error(r) for r in report)
    err = report.get("error", "") if isinstance(report, dict) else ""
    return "Missing required packages" in err or "Failed to get dependencies" in err


async def _run(msg: ScanJobMsg) -> dict:
    workdir = tempfile.mkdtemp(prefix="var-scan-")
    try:
        clone_url = await _build_clone_url(msg.repo_url, msg.scanner)
        await _git_clone(clone_url, msg.branch, workdir)

        scanner = msg.scanner
        if scanner == "trivy":
            raw_report = await _run_trivy(workdir)
        else:
            raw_report = await _run_snyk(workdir, msg.repo_url)
            if _snyk_dep_error(raw_report):
                logger.info("Snyk dep resolution failed for %s — falling back to Trivy", msg.repo_url)
                raw_report = await _run_trivy(workdir)
                scanner = "trivy"

        # If Trivy found nothing and there are Python requirements, try pip-audit
        nothing = _trivy_found_nothing(raw_report)
        logger.info("Trivy nothing=%s scanner=%s for %s", nothing, scanner, msg.repo_url)
        if scanner == "trivy" and nothing:
            try:
                pip_result = await _run_pip_audit(workdir)
            except Exception as exc:
                logger.warning("pip-audit failed for %s: %s", msg.repo_url, exc)
                pip_result = None
            if pip_result:
                logger.info("Using pip-audit results for %s", msg.repo_url)
                raw_report = pip_result

        return await _ingest(raw_report, scanner, msg.repo_url, msg.submitted_by)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


# ── Git clone ──────────────────────────────────────────────────────

async def _build_clone_url(repo_url: str, scanner: str) -> str:
    """
    Build an authenticated clone URL.
    repo_url can be 'org/repo', 'github.com/org/repo', or 'bitbucket.org/org/repo'.
    Falls back to public HTTPS for unrecognised hosts.
    """
    host, path = _parse_repo_url(repo_url)

    if "bitbucket" in host:
        user = settings.bitbucket_username
        pwd = settings.bitbucket_app_password
        if user and pwd:
            return f"https://{user}:{pwd}@bitbucket.org/{path}.git"
        return f"https://bitbucket.org/{path}.git"

    # Default: GitHub
    if settings.github_app_id and settings.github_app_private_key_path:
        try:
            from var_core.scm.github_auth import get_installation_token
            tok = await get_installation_token()
            return f"https://x-access-token:{tok.token}@github.com/{path}.git"
        except Exception as e:
            logger.warning("GitHub App auth failed, falling back to public clone: %s", e)

    return f"https://github.com/{path}.git"


def _parse_repo_url(repo_url: str) -> tuple[str, str]:
    """Return (host, owner/repo) from various URL formats."""
    url = repo_url.strip().rstrip("/")
    if "/" not in url:
        return "github.com", url
    parts = url.split("/")
    if "." in parts[0]:               # host/owner/repo
        return parts[0], "/".join(parts[1:3])
    return "github.com", "/".join(parts[:2])   # owner/repo


async def _git_clone(clone_url: str, branch: str, dest: str) -> None:
    branches = list(dict.fromkeys([branch, "master", "main"]))  # try specified first, no dupes
    last_err = b""
    for b in branches:
        proc = await asyncio.create_subprocess_exec(
            "git", "clone", "--depth=1", f"--branch={b}",
            "--single-branch", clone_url, dest,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        _, stderr = await asyncio.wait_for(proc.communicate(), timeout=120)
        if proc.returncode == 0:
            return
        last_err = stderr
        # Remove partial clone dir before retrying
        shutil.rmtree(dest, ignore_errors=True)
    raise RuntimeError(f"git clone failed: {last_err.decode()[:500]}")


# ── Trivy ─────────────────────────────────────────────────────────

async def _run_trivy(workdir: str) -> dict:
    out_file = os.path.join(workdir, "__trivy_result.json")
    proc = await asyncio.create_subprocess_exec(
        "trivy", "fs",
        "--format", "json",
        "--output", out_file,
        "--scanners", "vuln",
        "--exit-code", "0",      # don't fail on findings
        workdir,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await asyncio.wait_for(proc.communicate(), timeout=300)
    if not os.path.exists(out_file):
        raise RuntimeError("Trivy produced no output file")
    with open(out_file) as f:
        return json.load(f)


# ── Snyk ──────────────────────────────────────────────────────────

async def _run_snyk(workdir: str, repo_url: str) -> dict:
    token = await _get_snyk_token()
    if not token:
        raise RuntimeError("Snyk API token not configured — add it in Settings → Snyk")

    env = {**os.environ, "SNYK_TOKEN": token, "HOME": workdir}
    proc = await asyncio.create_subprocess_exec(
        "snyk", "test", "--json", "--all-projects",
        cwd=workdir,
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=300)
    # snyk exits non-zero when vulnerabilities are found; that's expected
    raw = stdout.decode()
    if not raw.strip():
        raise RuntimeError("Snyk produced no output")
    return json.loads(raw)


async def _get_snyk_token() -> str:
    """Read Snyk API token from IntegrationSettings DB, fall back to env."""
    env_token = os.getenv("SNYK_TOKEN", "")
    if env_token:
        return env_token
    try:
        async with AsyncSessionLocal() as db:
            row = await db.get(IntegrationSettingsModel, "snyk")
            return (row.value or {}).get("api_token", "") if row else ""
    except Exception:
        return ""


# ── Ingest via orchestrator API ────────────────────────────────────

async def _ingest(raw_report: dict, source: str, repo_url: str, submitted_by: str) -> dict:
    _, path = _parse_repo_url(repo_url)
    payload = {
        "source": source,
        "raw_report": raw_report,
        "repo_hint": path,
        "submitted_by": submitted_by or "scan-pipeline",
        "auto_campaign": True,
    }
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.post(f"{ORCHESTRATOR_URL}/api/v1/vulnerabilities/ingest",
                              json=payload)
        r.raise_for_status()
        data = r.json()

    return {
        "vulns_found": data.get("parsed", 0),
        "campaigns_created": data.get("campaigns_created", 0),
        "campaigns": data.get("campaigns", []),   # includes both new (is_new=True) and existing (is_new=False)
    }


# ── DB helpers ────────────────────────────────────────────────────

async def _set_status(scan_id: str, status: str, **fields) -> None:
    try:
        async with AsyncSessionLocal() as db:
            scan = await db.get(ScanModel, scan_id)
            if scan:
                scan.status = status
                scan.updated_at = datetime.utcnow()
                for k, v in fields.items():
                    setattr(scan, k, v)
                await db.commit()
    except Exception:
        logger.exception("Failed to update scan %s status to %s", scan_id, status)
