"""
Snyk JSON adapter.

Handles output from:
  snyk test  --json          (project-level test results)
  snyk monitor --json        (same schema, persisted to Snyk cloud)
  snyk container test --json (container image scan)
  snyk iac test --json       (IaC findings — mapped to CONFIG fix type)

Snyk may emit a single object or a list of objects (one per subproject).
Schema reference: https://docs.snyk.io/snyk-api/reference/test-v1
"""
import logging
from datetime import datetime

from var_core.schemas.vulnerability import (
    NormalizedVuln, AffectedPackage, FixType,
)
from orchestrator.vuln_parser.base import (
    parse_severity, snyk_pm_to_ecosystem, infer_fix_type,
)

logger = logging.getLogger(__name__)


def parse(raw: dict | list, repo_hint: str | None = None) -> list[NormalizedVuln]:
    """
    Parse a Snyk JSON report (or list of reports) into NormalizedVuln instances.
    """
    # Snyk can return an array for multi-project workspaces
    if isinstance(raw, list):
        results: list[NormalizedVuln] = []
        for sub in raw:
            results.extend(_parse_one(sub, repo_hint))
        return results
    return _parse_one(raw, repo_hint)


def _parse_one(report: dict, repo_hint: str | None) -> list[NormalizedVuln]:
    seen: set[str] = set()
    results: list[NormalizedVuln] = []

    project_name = report.get("projectName") or report.get("path") or repo_hint or ""
    effective_repo = repo_hint or project_name or None
    pkg_manager = report.get("packageManager") or report.get("platform") or ""
    ecosystem = snyk_pm_to_ecosystem(pkg_manager)

    # IaC results live under `infrastructureAsCodeIssues` not `vulnerabilities`
    iac_issues = report.get("infrastructureAsCodeIssues") or []
    for issue in iac_issues:
        vuln = _normalise_iac(issue, effective_repo, pkg_manager, project_name)
        if vuln and vuln.source_finding_id not in seen:
            seen.add(vuln.source_finding_id)
            results.append(vuln)

    for vuln_raw in report.get("vulnerabilities") or []:
        # Snyk uses its own ID (SNYK-…); prefer the CVE alias when present
        identifiers = vuln_raw.get("identifiers") or {}
        cve_ids: list[str] = identifiers.get("CVE") or identifiers.get("cve") or []
        snyk_id: str = vuln_raw.get("id", "")

        canonical_id = cve_ids[0] if cve_ids else f"SNYK-{snyk_id}"
        if not canonical_id:
            continue

        # Dedup on (canonical_id, package, version)
        pkg_name = vuln_raw.get("packageName") or vuln_raw.get("name") or ""
        installed = vuln_raw.get("version") or ""
        dedup_key = f"{canonical_id}::{pkg_name}::{installed}"
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        # Snyk gives fixedIn as a list; take the first (lowest fixed version)
        fixed_list: list[str] = vuln_raw.get("fixedIn") or []
        fixed_version = fixed_list[0] if fixed_list else None

        # Ecosystem override per-vulnerability (Snyk sometimes embeds it)
        vuln_pm = vuln_raw.get("packageManager") or pkg_manager
        vuln_ecosystem = snyk_pm_to_ecosystem(vuln_pm) if vuln_pm else ecosystem

        # CVSS
        cvss_score = float(vuln_raw.get("cvssScore") or vuln_raw.get("CVSSv3Score") or 0.0)
        cvss_vector = vuln_raw.get("CVSSv3") or vuln_raw.get("cvssV3Vector") or ""

        # Upgrade/patch path hints
        is_patchable = bool(vuln_raw.get("isPatchable"))
        is_upgradable = bool(vuln_raw.get("isUpgradable"))
        if is_patchable and not fixed_version:
            fix_type = FixType.SOURCE_PATCH
        elif not fixed_version and not is_upgradable:
            fix_type = FixType.NO_FIX_AVAILABLE
        else:
            fix_type = infer_fix_type(fixed_version, installed)

        affected_pkg = AffectedPackage(
            ecosystem=vuln_ecosystem,
            name=pkg_name,
            affected_versions=f"< {fixed_version}" if fixed_version else installed,
            fixed_version=fixed_version,
            fix_type=fix_type,
        )

        results.append(NormalizedVuln(
            cve_id=canonical_id,
            cvss_v3=cvss_score,
            cvss_vector=cvss_vector,
            severity=parse_severity(vuln_raw.get("severity", "unknown")),
            title=vuln_raw.get("title") or canonical_id,
            description=vuln_raw.get("description") or "",
            affected_package=affected_pkg,
            affected_repo=effective_repo,
            source="snyk",
            source_finding_id=f"snyk::{snyk_id}::{pkg_name}::{installed}",
            raw_evidence={
                "snyk_id": snyk_id,
                "project": project_name,
                "from_chain": (vuln_raw.get("from") or [])[:5],
                "upgrade_path": (vuln_raw.get("upgradePath") or [])[:5],
                "all_cves": cve_ids,
            },
            scan_timestamp=_parse_ts(report.get("summary", {}).get("timestamp") if isinstance(report.get("summary"), dict) else None),
        ))

    logger.debug("snyk adapter: %d findings from %s", len(results), project_name)
    return results


def _normalise_iac(issue: dict, repo: str | None, pm: str, project: str) -> NormalizedVuln | None:
    issue_id = issue.get("id") or issue.get("publicId") or ""
    if not issue_id:
        return None

    snyk_severity = issue.get("severity") or "low"
    score = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.0}.get(snyk_severity.lower(), 2.0)

    return NormalizedVuln(
        cve_id=f"SNYK-IAC-{issue_id}",
        cvss_v3=score,
        cvss_vector="",
        severity=parse_severity(snyk_severity),
        title=issue.get("title") or issue_id,
        description=issue.get("description") or "",
        affected_package=AffectedPackage(
            ecosystem=snyk_pm_to_ecosystem(pm) if pm else __import__(
                "var_core.schemas.vulnerability", fromlist=["Ecosystem"]
            ).Ecosystem.TERRAFORM,
            name=issue.get("path") or project or "infrastructure",
            affected_versions="*",
            fixed_version=None,
            fix_type=FixType.CONFIG,
        ),
        affected_repo=repo,
        source="snyk",
        source_finding_id=f"snyk-iac::{issue_id}",
        raw_evidence={"issue": issue},
    )


def _parse_ts(raw: str | None) -> datetime:
    if not raw:
        return datetime.utcnow()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(raw[:19], fmt[:19])
        except ValueError:
            continue
    return datetime.utcnow()
