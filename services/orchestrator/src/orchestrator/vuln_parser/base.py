"""Shared helpers for vulnerability parsers."""
from var_core.schemas.vulnerability import VulnSeverity, Ecosystem, FixType


# ── severity ──────────────────────────────────────────────────────

_SEV_MAP: dict[str, VulnSeverity] = {
    "critical": VulnSeverity.CRITICAL,
    "high":     VulnSeverity.HIGH,
    "medium":   VulnSeverity.MEDIUM,
    "moderate": VulnSeverity.MEDIUM,
    "low":      VulnSeverity.LOW,
    "info":     VulnSeverity.INFO,
    "unknown":  VulnSeverity.INFO,
    "negligible": VulnSeverity.INFO,
}


def parse_severity(raw: str) -> VulnSeverity:
    return _SEV_MAP.get(raw.lower().strip(), VulnSeverity.INFO)


# ── ecosystem ─────────────────────────────────────────────────────

# Trivy `Type` field values → Ecosystem
_TRIVY_TYPE_MAP: dict[str, Ecosystem] = {
    "pom":              Ecosystem.MAVEN,
    "jar":              Ecosystem.MAVEN,
    "gradle":           Ecosystem.MAVEN,
    "npm":              Ecosystem.NPM,
    "yarn":             Ecosystem.NPM,
    "node-pkg":         Ecosystem.NPM,
    "pip":              Ecosystem.PIP,
    "pipenv":           Ecosystem.PIP,
    "poetry":           Ecosystem.PIP,
    "requirements":     Ecosystem.PIP,
    "gomod":            Ecosystem.GO,
    "gobinary":         Ecosystem.GO,
    "cargo":            Ecosystem.CARGO,
    "gemspec":          Ecosystem.GEM,
    "bundler":          Ecosystem.GEM,
    "os-pkgs":          Ecosystem.DOCKER,
    "debian":           Ecosystem.DOCKER,
    "ubuntu":           Ecosystem.DOCKER,
    "alpine":           Ecosystem.DOCKER,
    "redhat":           Ecosystem.DOCKER,
    "amazon":           Ecosystem.DOCKER,
    "helm":             Ecosystem.HELM,
    "terraform":        Ecosystem.TERRAFORM,
}

# Snyk `packageManager` / language field values
_SNYK_PKG_MAP: dict[str, Ecosystem] = {
    "maven":            Ecosystem.MAVEN,
    "gradle":           Ecosystem.MAVEN,
    "npm":              Ecosystem.NPM,
    "yarn":             Ecosystem.NPM,
    "pip":              Ecosystem.PIP,
    "pipenv":           Ecosystem.PIP,
    "poetry":           Ecosystem.PIP,
    "gomodules":        Ecosystem.GO,
    "gomod":            Ecosystem.GO,
    "cargo":            Ecosystem.CARGO,
    "rubygems":         Ecosystem.GEM,
    "bundler":          Ecosystem.GEM,
    "docker":           Ecosystem.DOCKER,
    "terraform":        Ecosystem.TERRAFORM,
    "helm":             Ecosystem.HELM,
}


def trivy_type_to_ecosystem(trivy_type: str) -> Ecosystem:
    return _TRIVY_TYPE_MAP.get(trivy_type.lower(), Ecosystem.NPM)


def snyk_pm_to_ecosystem(pm: str) -> Ecosystem:
    return _SNYK_PKG_MAP.get(pm.lower().strip(), Ecosystem.NPM)


# ── fix type ──────────────────────────────────────────────────────

def infer_fix_type(
    fixed_version: str | None,
    current_version: str,
) -> FixType:
    """
    Heuristic: compare major version component of fixed vs current.
    Falls back to dep_bump when versions can't be parsed.
    """
    if not fixed_version:
        return FixType.NO_FIX_AVAILABLE

    def _major(v: str) -> int | None:
        try:
            return int(v.strip().lstrip("v~^>=< ").split(".")[0])
        except (ValueError, IndexError):
            return None

    cur_major = _major(current_version)
    fix_major = _major(fixed_version)
    if cur_major is not None and fix_major is not None and fix_major > cur_major:
        return FixType.MAJOR_BUMP
    return FixType.DEP_BUMP


# ── CVSS extraction ───────────────────────────────────────────────

def extract_cvss(cvss_block: dict) -> tuple[float, str]:
    """
    Return (score, vector) from a Trivy CVSS block:
    {"nvd": {"V3Score": 10.0, "V3Vector": "..."}, "redhat": {...}}
    """
    for source in ("nvd", "ghsa", "redhat", "oracle"):
        sub = cvss_block.get(source, {})
        score = sub.get("V3Score") or sub.get("v3Score")
        vector = sub.get("V3Vector") or sub.get("v3Vector", "")
        if score is not None:
            return float(score), vector
    return 0.0, ""
