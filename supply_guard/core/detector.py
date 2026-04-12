"""
detector.py - Parses git diff to detect changed dependencies.

Supports: requirements.txt, poetry.lock, package.json, package-lock.json
"""

import re
import json
import logging
import subprocess
from typing import List, Dict, Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public data shape
# ---------------------------------------------------------------------------

DependencyChange = Dict  # {"name", "old", "new", "ecosystem"}


# ---------------------------------------------------------------------------
# Git diff helpers
# ---------------------------------------------------------------------------

def get_git_diff(base_branch: str = "main") -> str:
    """
    Return the unified diff between HEAD and base_branch.
    Falls back to an empty string if git is unavailable or repo not found.
    """
    try:
        result = subprocess.run(
            ["git", "diff", f"{base_branch}...HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0 or not result.stdout.strip():
            # Fallback: two-dot diff (useful in shallow clones / missing merge base)
            result = subprocess.run(
                ["git", "diff", base_branch, "HEAD"],
                capture_output=True,
                text=True,
                timeout=30,
            )
        return result.stdout
    except (subprocess.SubprocessError, FileNotFoundError) as exc:
        logger.warning("git diff failed: %s", exc)
        return ""


def get_changed_files(base_branch: str = "main") -> List[str]:
    """Return list of file paths changed relative to base_branch."""
    try:
        result = subprocess.run(
            ["git", "diff", "--name-only", f"{base_branch}...HEAD"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return [f.strip() for f in result.stdout.splitlines() if f.strip()]
    except (subprocess.SubprocessError, FileNotFoundError) as exc:
        logger.warning("git diff --name-only failed: %s", exc)
        return []


# ---------------------------------------------------------------------------
# Version normalisation
# ---------------------------------------------------------------------------

def _normalize_version(version: str) -> str:
    """
    Strip semver range prefixes so we fetch the actual version, not a range.

    Examples:
        ^4.17.20  →  4.17.20
        ~2.1.0    →  2.1.0
        >=3.0.0   →  3.0.0
        1.2.3     →  1.2.3  (unchanged)
    """
    stripped = re.sub(r'^[^0-9]*', '', version).strip()
    return stripped if stripped else version


# ---------------------------------------------------------------------------
# File-specific parsers
# ---------------------------------------------------------------------------

def _parse_requirements_txt(diff: str) -> List[DependencyChange]:
    """
    Detect added/changed lines in requirements.txt diff blocks.

    A typical diff line looks like:
      -requests==2.31.0
      +requests==2.32.0
    """
    changes: List[DependencyChange] = []
    old_versions: Dict[str, str] = {}
    new_versions: Dict[str, str] = {}

    # Match pinned requirement lines: name==version or name>=version etc.
    req_pattern = re.compile(
        r'^([+\-])\s*([A-Za-z0-9_.\-]+)\s*==\s*([^\s;#]+)', re.MULTILINE
    )

    for match in req_pattern.finditer(diff):
        sign, name, version = match.group(1), match.group(2).lower(), match.group(3)
        if sign == "-":
            old_versions[name] = version
        else:
            new_versions[name] = version

    for name, new_ver in new_versions.items():
        old_ver = old_versions.get(name, "unknown")
        if old_ver != new_ver:
            changes.append({
                "name": name,
                "old": old_ver,
                "new": new_ver,
                "ecosystem": "pypi",
            })

    return changes


def _parse_poetry_lock(diff: str) -> List[DependencyChange]:
    """
    Detect version changes in poetry.lock diff blocks.

    poetry.lock blocks look like:
      [[package]]
      name = "requests"
      version = "2.32.0"
    """
    changes: List[DependencyChange] = []

    # Capture removed (-) and added (+) name/version lines
    removed: Dict[str, str] = {}
    added: Dict[str, str] = {}

    # We process the diff line by line to associate name with version
    current_sign: Optional[str] = None
    current_name: Optional[str] = None

    name_re = re.compile(r'^([+\-])name\s*=\s*"([^"]+)"')
    ver_re = re.compile(r'^([+\-])version\s*=\s*"([^"]+)"')

    lines = diff.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        nm = name_re.match(line)
        if nm:
            current_sign = nm.group(1)
            current_name = nm.group(2).lower()
        elif current_name:
            vm = ver_re.match(line)
            if vm and vm.group(1) == current_sign:
                version = vm.group(2)
                if current_sign == "-":
                    removed[current_name] = version
                else:
                    added[current_name] = version
                current_name = None
        i += 1

    for name, new_ver in added.items():
        old_ver = removed.get(name, "unknown")
        if old_ver != new_ver:
            changes.append({
                "name": name,
                "old": old_ver,
                "new": new_ver,
                "ecosystem": "pypi",
            })

    return changes


def _parse_package_json(diff: str) -> List[DependencyChange]:
    """
    Detect version changes in package.json diff blocks.

    Looks for patterns like:
      -    "lodash": "^4.17.20",
      +    "lodash": "^4.17.21",
    """
    changes: List[DependencyChange] = []
    old_versions: Dict[str, str] = {}
    new_versions: Dict[str, str] = {}

    pkg_pattern = re.compile(
        r'^([+\-])\s+"([A-Za-z0-9@/_.\-]+)"\s*:\s*"([^"]+)"', re.MULTILINE
    )

    # Keywords that are not package names
    skip_keys = {
        "name", "version", "description", "main", "scripts",
        "keywords", "author", "license", "repository", "bugs", "homepage",
    }

    for match in pkg_pattern.finditer(diff):
        sign, name, version = match.group(1), match.group(2), match.group(3)
        if name.lower() in skip_keys:
            continue
        # Only track semver-like strings (not file paths etc.)
        if not re.match(r'^[\^~]?\d', version):
            continue
        if sign == "-":
            old_versions[name] = version
        else:
            new_versions[name] = version

    for name, new_ver in new_versions.items():
        old_ver = old_versions.get(name, "unknown")
        # Normalize: ^4.17.20 → 4.17.20 so fetcher can look up the exact version
        old_norm = _normalize_version(old_ver)
        new_norm = _normalize_version(new_ver)
        if old_norm != new_norm:
            changes.append({
                "name": name,
                "old": old_norm,
                "new": new_norm,
                "ecosystem": "npm",
            })

    return changes


def _parse_package_lock_json(diff: str) -> List[DependencyChange]:
    """
    Detect version changes in package-lock.json diff blocks (v2/v3 format).

    Looks for resolved package blocks:
      "node_modules/lodash": {
        ...
        "version": "4.17.21",
    """
    changes: List[DependencyChange] = []
    old_versions: Dict[str, str] = {}
    new_versions: Dict[str, str] = {}

    # Match diff hunk lines for package entries
    pkg_header_re = re.compile(r'^([+\-])\s+"node_modules/([^"]+)"\s*:\s*\{')
    ver_re = re.compile(r'^([+\-])\s+"version"\s*:\s*"([^"]+)"')

    lines = diff.splitlines()
    current_sign: Optional[str] = None
    current_name: Optional[str] = None

    for line in lines:
        hm = pkg_header_re.match(line)
        if hm:
            current_sign = hm.group(1)
            current_name = hm.group(2)
            continue

        if current_name:
            vm = ver_re.match(line)
            if vm:
                sign, version = vm.group(1), vm.group(2)
                if sign == "-":
                    old_versions[current_name] = version
                elif sign == "+":
                    new_versions[current_name] = version
                current_name = None

    for name, new_ver in new_versions.items():
        old_ver = old_versions.get(name, "unknown")
        if old_ver != new_ver:
            changes.append({
                "name": name,
                "old": old_ver,
                "new": new_ver,
                "ecosystem": "npm",
            })

    return changes


# ---------------------------------------------------------------------------
# Diff splitter – extract per-file diff blocks
# ---------------------------------------------------------------------------

def _split_diff_by_file(full_diff: str) -> Dict[str, str]:
    """
    Split a full git diff into a mapping of {filename: diff_block}.
    """
    file_diffs: Dict[str, str] = {}
    current_file: Optional[str] = None
    current_lines: List[str] = []

    for line in full_diff.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current_file and current_lines:
                file_diffs[current_file] = "".join(current_lines)
            # Extract 'b/filename' portion
            parts = line.split(" b/", 1)
            current_file = parts[1].strip() if len(parts) == 2 else None
            current_lines = [line]
        elif current_file is not None:
            current_lines.append(line)

    if current_file and current_lines:
        file_diffs[current_file] = "".join(current_lines)

    return file_diffs


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

PARSER_MAP = {
    "requirements.txt": _parse_requirements_txt,
    "poetry.lock": _parse_poetry_lock,
    "package.json": _parse_package_json,
    "package-lock.json": _parse_package_lock_json,
}


def detect_changes(base_branch: str = "main", diff_text: Optional[str] = None) -> List[DependencyChange]:
    """
    Return a list of dependency changes detected in the git diff.

    Args:
        base_branch: Branch to compare against (default: main).
        diff_text:   Pre-computed diff text (overrides git call; useful for tests).

    Returns:
        List of DependencyChange dicts.
    """
    if diff_text is None:
        diff_text = get_git_diff(base_branch)

    if not diff_text:
        logger.info("No diff detected against %s", base_branch)
        return []

    file_diffs = _split_diff_by_file(diff_text)
    all_changes: List[DependencyChange] = []

    for filename, file_diff in file_diffs.items():
        # Match on the basename only so nested paths work (src/requirements.txt)
        basename = filename.split("/")[-1]
        parser = PARSER_MAP.get(basename)
        if parser:
            logger.debug("Parsing %s with %s", filename, parser.__name__)
            detected = parser(file_diff)
            logger.info("Detected %d change(s) in %s", len(detected), filename)
            all_changes.extend(detected)

    # Deduplicate: same package may appear in both requirements.txt and poetry.lock
    seen = set()
    unique: List[DependencyChange] = []
    for change in all_changes:
        key = (change["name"], change["ecosystem"])
        if key not in seen:
            seen.add(key)
            unique.append(change)

    return unique
