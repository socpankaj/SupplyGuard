"""
reader.py - Reads dependency files directly (no git required).

Used by the `full-scan` command for:
  - New projects with no git history
  - First-time scans of an existing repo
  - Auditing ALL current dependencies (not just changes)

Supports: requirements.txt, poetry.lock, package.json, package-lock.json
"""

import re
import json
import logging
from pathlib import Path
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)

Dependency = Dict  # {"name", "version", "ecosystem"}


# ---------------------------------------------------------------------------
# requirements.txt
# ---------------------------------------------------------------------------

def read_requirements_txt(path: Path) -> List[Dependency]:
    """Parse a requirements.txt file and return pinned packages."""
    deps = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Cannot read %s: %s", path, exc)
        return deps

    for line in text.splitlines():
        line = line.strip()
        # Skip comments, blank lines, and unpinned extras
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Match name==version (exact pins only — most reliable to fetch)
        m = re.match(r'^([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)', line)
        if m:
            deps.append({
                "name": m.group(1).lower(),
                "version": m.group(2),
                "ecosystem": "pypi",
            })
        else:
            # Non-pinned dep: record name with unknown version
            m2 = re.match(r'^([A-Za-z0-9_.\-]+)', line)
            if m2:
                deps.append({
                    "name": m2.group(1).lower(),
                    "version": "unknown",
                    "ecosystem": "pypi",
                })
    return deps


# ---------------------------------------------------------------------------
# poetry.lock
# ---------------------------------------------------------------------------

def read_poetry_lock(path: Path) -> List[Dependency]:
    """Parse a poetry.lock file and return all locked packages."""
    deps = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("Cannot read %s: %s", path, exc)
        return deps

    # Each package block starts with [[package]]
    current_name: Optional[str] = None
    current_version: Optional[str] = None

    name_re = re.compile(r'^name\s*=\s*"([^"]+)"')
    ver_re  = re.compile(r'^version\s*=\s*"([^"]+)"')

    for line in text.splitlines():
        line = line.strip()
        if line == "[[package]]":
            if current_name and current_version:
                deps.append({
                    "name": current_name,
                    "version": current_version,
                    "ecosystem": "pypi",
                })
            current_name = None
            current_version = None
            continue
        m = name_re.match(line)
        if m:
            current_name = m.group(1).lower()
            continue
        m = ver_re.match(line)
        if m:
            current_version = m.group(1)

    # Flush last package
    if current_name and current_version:
        deps.append({
            "name": current_name,
            "version": current_version,
            "ecosystem": "pypi",
        })

    return deps


# ---------------------------------------------------------------------------
# package.json
# ---------------------------------------------------------------------------

def read_package_json(path: Path) -> List[Dependency]:
    """
    Parse a package.json and return declared dependencies.
    Strips semver range prefixes (^, ~) to get a bare version for fetching.
    """
    deps = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Cannot parse %s: %s", path, exc)
        return deps

    skip_keys = {
        "name", "version", "description", "main", "scripts",
        "keywords", "author", "license", "repository", "bugs", "homepage",
    }

    for section in ("dependencies", "devDependencies", "peerDependencies"):
        for pkg_name, version_spec in data.get(section, {}).items():
            if pkg_name.lower() in skip_keys:
                continue
            # Strip ^ ~ >= <= > < to get bare version
            bare = re.sub(r'^[^0-9]*', '', version_spec).strip()
            deps.append({
                "name": pkg_name,
                "version": bare if bare else version_spec,
                "ecosystem": "npm",
            })

    return deps


# ---------------------------------------------------------------------------
# package-lock.json
# ---------------------------------------------------------------------------

def read_package_lock_json(path: Path) -> List[Dependency]:
    """
    Parse a package-lock.json (v2/v3) and return resolved packages.
    Only top-level node_modules entries are included (no hoisted duplicates).
    """
    deps = []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Cannot parse %s: %s", path, exc)
        return deps

    packages = data.get("packages", {})
    for pkg_path, info in packages.items():
        # Only direct node_modules/<name> entries (skip nested paths)
        if not pkg_path.startswith("node_modules/"):
            continue
        # Skip deeply nested: node_modules/a/node_modules/b
        rel = pkg_path[len("node_modules/"):]
        if "node_modules" in rel:
            continue
        version = info.get("version", "unknown")
        deps.append({
            "name": rel,
            "version": version,
            "ecosystem": "npm",
        })

    # Fallback to v1 format
    if not deps:
        for pkg_name, info in data.get("dependencies", {}).items():
            version = info.get("version", "unknown")
            deps.append({
                "name": pkg_name,
                "version": version,
                "ecosystem": "npm",
            })

    return deps


# ---------------------------------------------------------------------------
# Auto-discover and read all dependency files in a directory
# ---------------------------------------------------------------------------

READERS = {
    "requirements.txt": read_requirements_txt,
    "poetry.lock":      read_poetry_lock,
    "package.json":     read_package_json,
    "package-lock.json": read_package_lock_json,
}


def discover_and_read(root: Path, max_depth: int = 3) -> List[Dependency]:
    """
    Walk up to max_depth levels under root looking for known dependency files.
    Returns all discovered dependencies (deduplicated by name+ecosystem).
    """
    all_deps: List[Dependency] = []
    seen_files = set()

    for depth in range(max_depth + 1):
        # Build glob pattern for this depth
        pattern = "/".join(["*"] * depth) + ("/" if depth > 0 else "") + "{requirements.txt,poetry.lock,package.json,package-lock.json}"
        for filename, reader in READERS.items():
            glob_pat = ("*/" * depth) + filename
            for fpath in sorted(root.glob(glob_pat)):
                if fpath in seen_files:
                    continue
                seen_files.add(fpath)
                logger.info("Reading %s", fpath.relative_to(root))
                found = reader(fpath)
                logger.info("  Found %d dependencies", len(found))
                all_deps.extend(found)

    # Deduplicate: prefer package-lock.json over package.json (more precise)
    seen = {}
    for dep in all_deps:
        key = (dep["name"], dep["ecosystem"])
        if key not in seen or dep["version"] != "unknown":
            seen[key] = dep

    return list(seen.values())
