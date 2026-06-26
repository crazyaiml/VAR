"""
Dependency bump patchers — edit manifest files to update a package version.
Each function receives the file content as a string and returns the updated content.
Raises ValueError if the package is not found in the manifest.
"""
import json
import re
import xml.etree.ElementTree as ET
from typing import Callable


# ── npm (package.json) ────────────────────────────────────────────

def bump_npm(content: str, pkg_name: str, new_version: str) -> str:
    data = json.loads(content)
    patched = False
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        if pkg_name in data.get(section, {}):
            data[section][pkg_name] = new_version
            patched = True
    if not patched:
        raise ValueError(f"{pkg_name} not found in package.json")
    return json.dumps(data, indent=2) + "\n"


# ── Maven (pom.xml) ──────────────────────────────────────────────

_MAVEN_NS_URI = "http://maven.apache.org/POM/4.0.0"


def bump_maven(content: str, pkg_name: str, new_version: str) -> str:
    """
    pkg_name expected as 'groupId:artifactId'.
    Edits the <version> tag inside the matching <dependency> block.
    Preserves XML formatting using regex to avoid namespace stripping by ElementTree.
    """
    group_id, _, artifact_id = pkg_name.partition(":")
    if not artifact_id:
        raise ValueError(f"Maven pkg_name must be 'groupId:artifactId', got: {pkg_name}")

    # Use regex to find and replace the version inside the matching dependency block
    pattern = re.compile(
        r"(<groupId>\s*" + re.escape(group_id) + r"\s*</groupId>\s*"
        r"<artifactId>\s*" + re.escape(artifact_id) + r"\s*</artifactId>\s*"
        r"<version>)([^<]*)(<\/version>)",
        re.DOTALL,
    )
    result, count = pattern.subn(rf"\g<1>{new_version}\3", content)
    if count == 0:
        raise ValueError(f"{pkg_name} not found in pom.xml")
    return result


# ── pip (requirements.txt) ───────────────────────────────────────

def bump_requirements_txt(content: str, pkg_name: str, new_version: str) -> str:
    lines = content.splitlines(keepends=True)
    updated = []
    patched = False
    for line in lines:
        stripped = line.strip()
        if stripped.lower().startswith(pkg_name.lower()):
            sep_match = re.match(r"([A-Za-z0-9_.-]+)\s*([><=!~^][^\s;#]*)?", stripped)
            if sep_match and sep_match.group(1).lower() == pkg_name.lower():
                updated.append(f"{pkg_name}=={new_version}\n")
                patched = True
                continue
        updated.append(line)
    if not patched:
        raise ValueError(f"{pkg_name} not found in requirements.txt")
    return "".join(updated)


# ── Go (go.mod) ──────────────────────────────────────────────────

def bump_go_mod(content: str, pkg_name: str, new_version: str) -> str:
    # Match 'pkg_name v<old>' and replace with 'pkg_name v<new>'
    version = new_version if new_version.startswith("v") else f"v{new_version}"
    pattern = re.compile(r"(" + re.escape(pkg_name) + r"\s+)v[^\s]+")
    result, count = pattern.subn(rf"\g<1>{version}", content)
    if count == 0:
        raise ValueError(f"{pkg_name} not found in go.mod")
    return result


# ── Cargo (Cargo.toml) ───────────────────────────────────────────

def bump_cargo_toml(content: str, pkg_name: str, new_version: str) -> str:
    # Simple version string replacement inside [dependencies] / [dev-dependencies]
    pattern = re.compile(
        r'(^' + re.escape(pkg_name) + r'\s*=\s*)"[^"]*"',
        re.MULTILINE,
    )
    result, count = pattern.subn(rf'\1"{new_version}"', content)
    if count == 0:
        # Try table form: pkg_name = { version = "x.y.z" }
        pattern2 = re.compile(
            r'(' + re.escape(pkg_name) + r'\s*=\s*\{[^}]*version\s*=\s*)"[^"]*"',
            re.MULTILINE | re.DOTALL,
        )
        result, count = pattern2.subn(rf'\1"{new_version}"', content)
    if count == 0:
        raise ValueError(f"{pkg_name} not found in Cargo.toml")
    return result


# ── Dockerfile (FROM) ─────────────────────────────────────────────

def bump_dockerfile(content: str, image_name: str, new_tag: str) -> str:
    pattern = re.compile(
        r"^(FROM\s+" + re.escape(image_name) + r"):[^\s]+",
        re.IGNORECASE | re.MULTILINE,
    )
    result, count = pattern.subn(rf"\1:{new_tag}", content)
    if count == 0:
        raise ValueError(f"{image_name} not found in Dockerfile FROM lines")
    return result


# ── Dispatcher ───────────────────────────────────────────────────

_BUMPERS: dict[str, Callable[[str, str, str], str]] = {
    "package.json":    bump_npm,
    "pom.xml":         bump_maven,
    "requirements.txt": bump_requirements_txt,
    "go.mod":          bump_go_mod,
    "Cargo.toml":      bump_cargo_toml,
    "Dockerfile":      bump_dockerfile,
}


def bump_dependency(filename: str, content: str, pkg_name: str, new_version: str) -> str:
    """Route to the correct bumper by filename. Returns updated file content."""
    from pathlib import Path
    bumper = _BUMPERS.get(Path(filename).name)
    if not bumper:
        raise ValueError(f"No bumper for file: {filename}")
    return bumper(content, pkg_name, new_version)
