"""
diff.py - Generates unified diffs between old and new package versions.

Strategy:
  1. Try `git diff --no-index` for clean unified diff output.
  2. Fall back to Python's difflib if git is unavailable.

Ignores test folders, docs, and build artifacts to reduce noise.
"""

import os
import re
import logging
import subprocess
import difflib
from pathlib import Path
from typing import Optional, List, Set

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths/patterns to exclude from diff analysis
# ---------------------------------------------------------------------------

IGNORED_DIR_PATTERNS: List[str] = [
    "test", "tests", "spec", "specs", "__tests__",
    "docs", "doc", "documentation",
    "dist", "build", "bin", "lib",
    ".git", "node_modules", "__pycache__",
    ".tox", ".pytest_cache", ".mypy_cache",
    "coverage", "htmlcov",
    "examples", "example", "demo",
    "benchmark", "benchmarks",
]

IGNORED_FILE_PATTERNS: List[str] = [
    r".*\.min\.js$",
    r".*\.map$",
    r".*\.pyc$",
    r".*\.(png|jpg|jpeg|gif|svg|ico|woff|woff2|ttf|eot)$",
    r".*\.md$",
    r".*\.rst$",
    r".*\.txt$",           # e.g. README.txt, but not requirements.txt (already analyzed)
    r"CHANGELOG.*",
    r"CHANGES.*",
    r"HISTORY.*",
    r"LICENSE.*",
    r"COPYING.*",
    r"AUTHORS.*",
]

_ignored_file_res = [re.compile(p, re.IGNORECASE) for p in IGNORED_FILE_PATTERNS]


def _should_ignore(path: Path) -> bool:
    """Return True if the path should be excluded from analysis."""
    parts = set(p.lower() for p in path.parts)
    for ign in IGNORED_DIR_PATTERNS:
        if ign in parts:
            return True
    name = path.name
    for pattern in _ignored_file_res:
        if pattern.match(name):
            return True
    return False


def _collect_source_files(root: Path) -> List[Path]:
    """
    Recursively collect relevant source files under root.
    Skips ignored directories and file patterns.
    """
    results: List[Path] = []
    if not root.exists():
        return results

    for dirpath, dirnames, filenames in os.walk(root):
        # Prune ignored directories in-place (modifies os.walk traversal)
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in IGNORED_DIR_PATTERNS and not d.startswith(".")
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root)
            if not _should_ignore(rel):
                results.append(fpath)

    return results


# ---------------------------------------------------------------------------
# Diff backends
# ---------------------------------------------------------------------------

def _path_is_ignored(path_str: str) -> bool:
    """
    Check if a path string (possibly absolute, possibly with mixed slashes)
    contains any ignored directory component or matches an ignored file pattern.
    """
    # Normalise to forward slashes and lowercase for matching
    normalised = path_str.replace("\\", "/").strip('"').strip("'")
    parts = [p for p in normalised.split("/") if p]
    for part in parts:
        if part.lower() in IGNORED_DIR_PATTERNS:
            return True
    # Check file-level patterns against the last component
    if parts:
        filename = parts[-1]
        for pattern in _ignored_file_res:
            if pattern.match(filename):
                return True
    return False


_DIFF_HEADER_RE = re.compile(
    r'^diff --git '
    r'(?:"a/([^"]+)"|a/(\S+))'   # a-side: quoted or unquoted
    r' '
    r'(?:"b/([^"]+)"|b/(\S+))',   # b-side: quoted or unquoted
    re.MULTILINE,
)


def _extract_b_path(diff_git_line: str) -> Optional[str]:
    """
    Extract the b-side file path from a 'diff --git ...' header line.
    Handles both quoted paths (Windows) and unquoted paths (Unix).
    """
    m = _DIFF_HEADER_RE.match(diff_git_line)
    if m:
        # Group 3 = quoted b-side, group 4 = unquoted b-side
        return m.group(3) or m.group(4)
    return None


def _filter_ignored_hunks(diff_text: Optional[str]) -> str:
    """
    Remove diff hunks for files that match IGNORED patterns.

    git diff --no-index includes all files; this strips sections we don't care about.
    Works with both Unix and Windows absolute paths in diff headers.
    """
    if not diff_text:
        return ""

    chunks: List[str] = []
    current_chunk: List[str] = []
    current_ignored: bool = False

    for line in diff_text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            # Flush previous chunk
            if current_chunk and not current_ignored:
                chunks.append("".join(current_chunk))
            current_chunk = [line]
            current_ignored = False

            b_path = _extract_b_path(line.rstrip())
            if b_path:
                current_ignored = _path_is_ignored(b_path)
        else:
            current_chunk.append(line)

    # Flush last chunk
    if current_chunk and not current_ignored:
        chunks.append("".join(current_chunk))

    return "".join(chunks)


def _git_diff_no_index(old_path: Path, new_path: Path) -> Optional[str]:
    """
    Use `git diff --no-index` to produce a unified diff between two directories.
    Returns diff text (with ignored paths stripped) or None on failure.
    """
    try:
        result = subprocess.run(
            [
                "git", "diff", "--no-index",
                "--unified=3",
                str(old_path),
                str(new_path),
            ],
            capture_output=True,
            timeout=60,
        )
        # git diff --no-index returns exit code 1 when there are differences (normal)
        if result.returncode in (0, 1):
            # Decode as UTF-8, replacing undecodable bytes to avoid cp1252 errors on Windows
            stdout = result.stdout.decode("utf-8", errors="replace") if result.stdout else ""
            return _filter_ignored_hunks(stdout)
        logger.debug("git diff --no-index exited with %d", result.returncode)
        return None
    except (subprocess.SubprocessError, FileNotFoundError) as exc:
        logger.debug("git diff --no-index unavailable: %s", exc)
        return None


def _python_diff(old_path: Path, new_path: Path) -> str:
    """
    Pure-Python fallback diff using difflib.
    Compares matching source files between old and new directories.
    """
    old_files = {f.relative_to(old_path): f for f in _collect_source_files(old_path)}
    new_files = {f.relative_to(new_path): f for f in _collect_source_files(new_path)}

    all_rel = set(old_files) | set(new_files)
    chunks: List[str] = []

    for rel in sorted(all_rel):
        old_text = old_files[rel].read_text(errors="replace") if rel in old_files else ""
        new_text = new_files[rel].read_text(errors="replace") if rel in new_files else ""

        if old_text == new_text:
            continue

        diff_lines = list(difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"old/{rel}",
            tofile=f"new/{rel}",
            n=3,
        ))
        if diff_lines:
            chunks.append("".join(diff_lines))

    return "\n".join(chunks)


# ---------------------------------------------------------------------------
# Source reader — used by risk engine for "newly introduced" check
# ---------------------------------------------------------------------------

def read_source_text(path: Optional[Path]) -> str:
    """
    Concatenate all relevant source files under path into a single string.

    Used to build the old-version baseline so the risk engine can distinguish
    patterns that already existed from patterns that are genuinely new.

    Returns "" if path is None or empty.
    """
    if not path or not path.exists():
        return ""

    parts: List[str] = []
    for fpath in _collect_source_files(path):
        try:
            parts.append(fpath.read_text(errors="replace"))
        except OSError:
            pass

    return "\n".join(parts)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def generate_diff(old_path: Optional[Path], new_path: Optional[Path]) -> str:
    """
    Generate a unified diff between old and new package directories.

    Args:
        old_path: Extracted directory of the old package version (may be None).
        new_path: Extracted directory of the new package version.

    Returns:
        Unified diff text as a string (may be empty).
    """
    if new_path is None:
        logger.warning("Cannot generate diff: new_path is None")
        return ""

    if old_path is None:
        # No previous version – treat entire new package as new code
        logger.info("No old version available; using full new package content as diff")
        new_files = _collect_source_files(new_path)
        chunks: List[str] = []
        for fpath in new_files:
            try:
                content = fpath.read_text(errors="replace")
            except OSError:
                continue
            diff_lines = list(difflib.unified_diff(
                [],
                content.splitlines(keepends=True),
                fromfile="/dev/null",
                tofile=str(fpath.relative_to(new_path)),
                n=3,
            ))
            chunks.append("".join(diff_lines))
        return "\n".join(chunks)

    # Try git diff first; fall back to Python diff
    diff = _git_diff_no_index(old_path, new_path)
    if diff is not None:
        return diff

    logger.debug("Falling back to Python difflib")
    return _python_diff(old_path, new_path)
