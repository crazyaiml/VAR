"""
Trivy JSON adapter.

Handles output from:
  trivy fs   --format json ...    (ArtifactType: filesystem)
  trivy image --format json ...   (ArtifactType: container_image)
  trivy repo  --format json ...   (ArtifactType: repository)

Schema reference: https://github.com/aquasecurity/trivy/blob/main/pkg/types/report.go
"""
import logging
from datetime import datetime

from var_core.schemas.vulnerability import (
    NormalizedVuln, AffectedPackage, Ecosystem,
)
from orchestrator.vuln_parser.base import (
    parse_severity, trivy_type_to_ecosystem, infer_fix_type, extract_cvss,
)

logger = logging.getLogger(__name__)


def parse(raw: dict, repo_hint: str | None = None) -> list[NormalizedVuln]:
    """
    Parse a Trivy JSON report into NormalizedVuln instances.
    One finding per (CVE, package, installed-version) tuple — deduped within the report.
    """
    seen: set[tuple[str, str, str]] = set()
    results: list[NormalizedVuln] = []

    artifact_type = raw.get("ArtifactType", "")
    artifact_name = raw.get("ArtifactName", repo_hint or "")
    scan_ts_raw = raw.get("CreatedAt") or raw.get("Metadata", {}).get("ImageConfig", {}).get("created")
    scan_ts = _parse_ts(scan_ts_raw)

    # Container image scans embed the repo in Metadata.RepoTags
    if not repo_hint and artifact_type == "container_image":
        tags = raw.get("Metadata", {}).get("RepoTags", [])
        if tags:
            repo_hint = tags[0].split(":")[0]

    for result in raw.get("Results", []):
        target = result.get("Target", "")
        result_type = result.get("Type", "")

        # For container image results the ecosystem comes from the OS / package layer type
        if artifact_type == "container_image" and result_type in ("", "os-pkgs"):
            ecosystem = Ecosystem.DOCKER
        else:
            ecosystem = trivy_type_to_ecosystem(result_type)

        for vuln in result.get("Vulnerabilities") or []:
            cve_id = vuln.get("VulnerabilityID", "")
            if not cve_id:
                continue

            pkg_name = vuln.get("PkgName", "")
            installed = vuln.get("InstalledVersion", "")
            key = (cve_id, pkg_name, installed)
            if key in seen:
                continue
            seen.add(key)

            fixed = vuln.get("FixedVersion") or ""
            cvss_block = vuln.get("CVSS") or {}
            score, vector = extract_cvss(cvss_block)
            # Fall back to the top-level score fields Trivy sometimes emits
            if score == 0.0:
                score = float(vuln.get("V3Score") or vuln.get("CVSSV3") or 0.0)

            severity = parse_severity(vuln.get("Severity", "UNKNOWN"))
            title = vuln.get("Title") or cve_id
            description = vuln.get("Description") or ""

            affected_pkg = AffectedPackage(
                ecosystem=ecosystem,
                name=pkg_name,
                affected_versions=f"< {fixed}" if fixed else installed,
                fixed_version=fixed or None,
                fix_type=infer_fix_type(fixed or None, installed),
            )

            results.append(NormalizedVuln(
                cve_id=cve_id,
                cvss_v3=score,
                cvss_vector=vector,
                severity=severity,
                title=title,
                description=description,
                affected_package=affected_pkg,
                affected_repo=repo_hint,
                source="trivy",
                source_finding_id=f"trivy::{cve_id}::{pkg_name}::{installed}",
                raw_evidence={
                    "target": target,
                    "artifact_name": artifact_name,
                    "artifact_type": artifact_type,
                    "references": vuln.get("References", [])[:5],
                },
                scan_timestamp=scan_ts,
            ))

    logger.debug("trivy adapter: %d findings from %s", len(results), artifact_name)
    return results


def _parse_ts(raw: str | None) -> datetime:
    if not raw:
        return datetime.utcnow()
    for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(raw[:26], fmt[:len(raw[:26])])
        except ValueError:
            continue
    return datetime.utcnow()
