"""
Manifest parsers — extract dependency lists from each ecosystem's manifest format.
All parsers return a list of dicts: {name, version, is_dev, version_constraint}.
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path


class DependencyRecord:
    __slots__ = ("name", "version_constraint", "is_dev", "ecosystem")

    def __init__(self, name: str, version_constraint: str, is_dev: bool, ecosystem: str):
        self.name = name
        self.version_constraint = version_constraint
        self.is_dev = is_dev
        self.ecosystem = ecosystem

    def pkg_id(self) -> str:
        """Canonical package ID for Neo4j: {ecosystem}:{name}"""
        return f"{self.ecosystem}:{self.name}"


# ── npm (package.json) ────────────────────────────────────────────

def parse_npm(content: str) -> list[DependencyRecord]:
    import json
    data = json.loads(content)
    deps: list[DependencyRecord] = []
    for name, constraint in data.get("dependencies", {}).items():
        deps.append(DependencyRecord(name, constraint, False, "npm"))
    for name, constraint in data.get("devDependencies", {}).items():
        deps.append(DependencyRecord(name, constraint, True, "npm"))
    return deps


# ── Maven (pom.xml) ──────────────────────────────────────────────

_MAVEN_NS = {"m": "http://maven.apache.org/POM/4.0.0"}


def parse_maven(content: str) -> list[DependencyRecord]:
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return []

    ns = _MAVEN_NS if root.tag.startswith("{") else {}

    def find(el, tag):
        t = f"m:{tag}" if ns else tag
        return el.find(t, ns)

    def findtext(el, tag, default=""):
        t = f"m:{tag}" if ns else tag
        v = el.findtext(t, default, ns)
        return v.strip() if v else default

    deps: list[DependencyRecord] = []
    deps_el = find(root, "dependencies")
    if deps_el is None:
        return deps

    for dep in deps_el:
        group_id = findtext(dep, "groupId")
        artifact_id = findtext(dep, "artifactId")
        version = findtext(dep, "version", "*")
        scope = findtext(dep, "scope", "compile")
        if group_id and artifact_id:
            name = f"{group_id}:{artifact_id}"
            is_dev = scope in ("test", "provided")
            deps.append(DependencyRecord(name, version, is_dev, "maven"))
    return deps


# ── pip (requirements.txt) ───────────────────────────────────────

_REQ_LINE = re.compile(r"^([A-Za-z0-9_.-]+)\s*([><=!~^][^;#\s]*)?")


def parse_requirements_txt(content: str) -> list[DependencyRecord]:
    deps: list[DependencyRecord] = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        m = _REQ_LINE.match(line)
        if m:
            deps.append(DependencyRecord(
                m.group(1).lower(), m.group(2) or "*", False, "pip"
            ))
    return deps


def parse_pyproject_toml(content: str) -> list[DependencyRecord]:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore[no-reattr]

    data = tomllib.loads(content)
    deps: list[DependencyRecord] = []

    # PEP 517 / poetry
    project_deps = (
        data.get("project", {}).get("dependencies", [])
        or data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    )
    if isinstance(project_deps, list):
        for dep in project_deps:
            m = _REQ_LINE.match(dep)
            if m:
                deps.append(DependencyRecord(m.group(1).lower(), m.group(2) or "*", False, "pip"))
    elif isinstance(project_deps, dict):
        for name, constraint in project_deps.items():
            if name == "python":
                continue
            c = constraint if isinstance(constraint, str) else "*"
            deps.append(DependencyRecord(name.lower(), c, False, "pip"))
    return deps


# ── Go (go.mod) ──────────────────────────────────────────────────

_GO_REQUIRE = re.compile(r"^\s+([^\s]+)\s+v([^\s]+)")


def parse_go_mod(content: str) -> list[DependencyRecord]:
    deps: list[DependencyRecord] = []
    in_require = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_require = True
            continue
        if in_require and stripped == ")":
            in_require = False
            continue
        if in_require or stripped.startswith("require "):
            m = _GO_REQUIRE.match(line) or re.match(r"require\s+(\S+)\s+v(\S+)", stripped)
            if m:
                deps.append(DependencyRecord(m.group(1), f"v{m.group(2)}", False, "go"))
    return deps


# ── Cargo (Cargo.toml) ───────────────────────────────────────────

def parse_cargo_toml(content: str) -> list[DependencyRecord]:
    try:
        import tomllib
    except ImportError:
        import tomli as tomllib  # type: ignore[no-reattr]

    data = tomllib.loads(content)
    deps: list[DependencyRecord] = []
    for section, is_dev in (("dependencies", False), ("dev-dependencies", True)):
        for name, val in data.get(section, {}).items():
            constraint = val if isinstance(val, str) else val.get("version", "*")
            deps.append(DependencyRecord(name, constraint, is_dev, "cargo"))
    return deps


# ── Dockerfile (FROM chain) ──────────────────────────────────────

_FROM_LINE = re.compile(r"^FROM\s+([^\s]+)(?:\s+AS\s+\S+)?", re.IGNORECASE)


def parse_dockerfile(content: str) -> list[DependencyRecord]:
    deps: list[DependencyRecord] = []
    for line in content.splitlines():
        m = _FROM_LINE.match(line.strip())
        if m:
            image = m.group(1)
            if image.lower() == "scratch":
                continue
            name, _, tag = image.partition(":")
            deps.append(DependencyRecord(name, tag or "latest", False, "docker"))
    return deps


# ── Dispatcher ───────────────────────────────────────────────────

PARSERS: dict[str, tuple[str, object]] = {
    "package.json":    ("npm",    parse_npm),
    "pom.xml":         ("maven",  parse_maven),
    "requirements.txt":("pip",    parse_requirements_txt),
    "pyproject.toml":  ("pip",    parse_pyproject_toml),
    "go.mod":          ("go",     parse_go_mod),
    "Cargo.toml":      ("cargo",  parse_cargo_toml),
    "Dockerfile":      ("docker", parse_dockerfile),
}


def parse_manifest(filename: str, content: str) -> list[DependencyRecord]:
    """Dispatch to the right parser by filename."""
    entry = PARSERS.get(Path(filename).name)
    if not entry:
        return []
    _, parser = entry
    try:
        return parser(content)  # type: ignore[operator]
    except Exception:
        return []
