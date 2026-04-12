"""
fetcher.py - Downloads package source tarballs for PyPI and npm packages.

Features:
  - Local disk cache at ~/.supply_guard/cache/
  - Parallel downloads via ThreadPoolExecutor
  - Extracts into temp directories for diff analysis
"""

import os
import json
import logging
import hashlib
import tarfile
import zipfile
import tempfile
import subprocess
import urllib.request
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional, Dict, List, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Cache configuration
# ---------------------------------------------------------------------------

CACHE_DIR = Path.home() / ".supply_guard" / "cache"
CACHE_DIR.mkdir(parents=True, exist_ok=True)

PYPI_JSON_URL = "https://pypi.org/pypi/{name}/{version}/json"
PYPI_SIMPLE_URL = "https://pypi.org/simple/{name}/"


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------

def _cache_key(name: str, version: str, ecosystem: str) -> Path:
    """Return the cache directory path for a specific package version."""
    safe = f"{ecosystem}_{name}_{version}".replace("/", "_").replace("\\", "_")
    return CACHE_DIR / safe


def _is_cached(name: str, version: str, ecosystem: str) -> Optional[Path]:
    """Return extracted package path if already cached, else None."""
    path = _cache_key(name, version, ecosystem)
    if path.exists() and any(path.iterdir()):
        logger.debug("Cache hit: %s@%s (%s)", name, version, ecosystem)
        return path
    return None


# ---------------------------------------------------------------------------
# PyPI fetcher
# ---------------------------------------------------------------------------

def _fetch_pypi_sdist_url(name: str, version: str) -> Optional[str]:
    """Query PyPI JSON API and return the .tar.gz sdist download URL."""
    url = PYPI_JSON_URL.format(name=name, version=version)
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read())
    except Exception as exc:
        logger.warning("PyPI metadata fetch failed for %s@%s: %s", name, version, exc)
        return None

    for release_file in data.get("urls", []):
        if release_file.get("packagetype") == "sdist":
            return release_file["url"]

    # Fallback: pick the first .tar.gz from releases
    for release_file in data.get("releases", {}).get(version, []):
        if release_file.get("url", "").endswith(".tar.gz"):
            return release_file["url"]

    logger.warning("No sdist found for %s@%s", name, version)
    return None


def _download_file(url: str, dest: Path) -> bool:
    """Download url to dest. Returns True on success."""
    try:
        logger.debug("Downloading %s → %s", url, dest)
        urllib.request.urlretrieve(url, dest)
        return True
    except Exception as exc:
        logger.warning("Download failed %s: %s", url, exc)
        return False


def _extract_tarball(archive: Path, dest: Path) -> bool:
    """Extract a .tar.gz or .tgz archive to dest."""
    try:
        with tarfile.open(archive, "r:gz") as tf:
            # Security: filter members to avoid path traversal
            members = [
                m for m in tf.getmembers()
                if not m.name.startswith("/") and ".." not in m.name
            ]
            tf.extractall(dest, members=members)
        return True
    except Exception as exc:
        logger.warning("Extraction failed %s: %s", archive, exc)
        return False


def fetch_pypi_package(name: str, version: str) -> Optional[Path]:
    """
    Download and extract a PyPI package sdist.
    Returns path to extracted directory, or None on failure.
    """
    cached = _is_cached(name, version, "pypi")
    if cached:
        return cached

    url = _fetch_pypi_sdist_url(name, version)
    if not url:
        return None

    work_dir = _cache_key(name, version, "pypi")
    work_dir.mkdir(parents=True, exist_ok=True)

    archive = work_dir / Path(url).name
    if not _download_file(url, archive):
        return None

    if not _extract_tarball(archive, work_dir):
        return None

    # Clean up the archive to save space
    try:
        archive.unlink()
    except OSError:
        pass

    return work_dir


# ---------------------------------------------------------------------------
# npm fetcher
# ---------------------------------------------------------------------------

def _npm_cmd() -> str:
    """Return the correct npm executable name for the current platform."""
    import sys
    return "npm.cmd" if sys.platform == "win32" else "npm"


def _npm_pack(name: str, version: str, dest: Path) -> Optional[Path]:
    """
    Run `npm pack <name>@<version>` in dest directory.
    Returns path to the .tgz file on success.
    """
    pkg_spec = f"{name}@{version}"
    try:
        result = subprocess.run(
            [_npm_cmd(), "pack", pkg_spec, "--quiet"],
            capture_output=True,
            cwd=str(dest),
            timeout=60,
        )
        stdout = result.stdout.decode("utf-8", errors="replace") if result.stdout else ""
        stderr = result.stderr.decode("utf-8", errors="replace") if result.stderr else ""

        if result.returncode != 0:
            logger.warning("npm pack failed for %s: %s", pkg_spec, stderr.strip())
            return None

        # npm pack prints the filename to stdout
        tgz_name = stdout.strip().splitlines()[-1]
        tgz_path = dest / tgz_name
        if tgz_path.exists():
            return tgz_path

        # Fallback: find any .tgz in dest
        matches = list(dest.glob("*.tgz"))
        return matches[0] if matches else None

    except (subprocess.SubprocessError, FileNotFoundError) as exc:
        logger.warning("npm pack error for %s: %s", pkg_spec, exc)
        return None


def fetch_npm_package(name: str, version: str) -> Optional[Path]:
    """
    Download and extract an npm package via `npm pack`.
    Returns path to extracted directory, or None on failure.
    """
    cached = _is_cached(name, version, "npm")
    if cached:
        return cached

    work_dir = _cache_key(name, version, "npm")
    work_dir.mkdir(parents=True, exist_ok=True)

    tgz_path = _npm_pack(name, version, work_dir)
    if not tgz_path:
        return None

    if not _extract_tarball(tgz_path, work_dir):
        return None

    try:
        tgz_path.unlink()
    except OSError:
        pass

    return work_dir


# ---------------------------------------------------------------------------
# Unified fetcher
# ---------------------------------------------------------------------------

def fetch_package(name: str, version: str, ecosystem: str) -> Optional[Path]:
    """
    Fetch a package by ecosystem.
    Returns extracted directory path or None.
    """
    if version in ("unknown", "", None):
        logger.debug("Skipping fetch for %s (unknown version)", name)
        return None

    if ecosystem == "pypi":
        return fetch_pypi_package(name, version)
    elif ecosystem == "npm":
        return fetch_npm_package(name, version)
    else:
        logger.warning("Unknown ecosystem: %s", ecosystem)
        return None


# ---------------------------------------------------------------------------
# Parallel batch fetcher
# ---------------------------------------------------------------------------

def fetch_packages_parallel(
    changes: List[Dict],
    max_workers: int = 6,
) -> Dict[Tuple[str, str, str], Optional[Path]]:
    """
    Fetch old and new versions for all dependency changes in parallel.

    Returns:
        dict mapping (name, version, ecosystem) → extracted Path or None
    """
    tasks: List[Tuple[str, str, str]] = []
    for change in changes:
        name = change["name"]
        eco = change["ecosystem"]
        if change["old"] not in ("unknown", "", None):
            tasks.append((name, change["old"], eco))
        tasks.append((name, change["new"], eco))

    results: Dict[Tuple[str, str, str], Optional[Path]] = {}

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(fetch_package, name, ver, eco): (name, ver, eco)
            for name, ver, eco in tasks
        }
        for future in as_completed(future_map):
            key = future_map[future]
            try:
                results[key] = future.result()
            except Exception as exc:
                logger.error("Fetch error for %s: %s", key, exc)
                results[key] = None

    return results
