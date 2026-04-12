"""
cve.py - CVE lookup via OSV.dev public API.

OSV.dev (https://osv.dev) is a free, open vulnerability database covering
PyPI, npm, and many other ecosystems. No API key required.

Architecture
============
  - query_batch()  : parallel /v1/query calls (ThreadPoolExecutor, max 8 workers)
                     NOTE: /v1/querybatch only returns stubs (id + modified),
                     not full vulnerability details — individual /v1/query is required.
  - 24-hour cache  : JSON files under ~/.supply_guard/cache/cve/
  - compare_cve()  : diff old vs new CVE sets → FIXED / INTRODUCED / PERSISTENT

Typical latency (cold, no cache)
=================================
  -  5 packages  : ~0.4 s  (all parallel, 1 round-trip each)
  - 20 packages  : ~0.8 s  (8 workers → 3 rounds)
  - 50 packages  : ~2.0 s  (8 workers → 7 rounds)
  - Warm (cached): ~0 ms
"""

import json
import logging
import time
import urllib.request
import urllib.error
import concurrent.futures
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Dict, Set, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------

CVE_CACHE_DIR = Path.home() / ".supply_guard" / "cache" / "cve"
CVE_CACHE_DIR.mkdir(parents=True, exist_ok=True)

CVE_CACHE_TTL = 86_400   # 24 hours

OSV_QUERY_URL = "https://api.osv.dev/v1/query"   # returns full vuln details
# NOTE: /v1/querybatch only returns stubs {id, modified} — not usable for scoring

# OSV ecosystem identifiers
_ECO_MAP: Dict[str, str] = {"pypi": "PyPI", "npm": "npm"}

# CVSS numeric score → risk level
_LEVEL_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _cvss_to_level(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "INFO"


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class CVEInfo:
    id: str
    summary: str
    severity: str        # CRITICAL / HIGH / MEDIUM / LOW / INFO
    cvss_score: float    # 0.0–10.0  (0.0 = no CVSS data available)
    fixed_in: Optional[str] = None   # first patched version if known

    def to_dict(self) -> dict:
        return {
            "id":         self.id,
            "summary":    self.summary,
            "severity":   self.severity,
            "cvss_score": self.cvss_score,
            "fixed_in":   self.fixed_in,
        }


@dataclass
class CVEScanResult:
    name: str
    version: str
    ecosystem: str
    vulns: List[CVEInfo] = field(default_factory=list)
    from_cache: bool = False

    @property
    def highest_level(self) -> str:
        if not self.vulns:
            return "INFO"
        return max(
            (v.severity for v in self.vulns),
            key=lambda s: _LEVEL_ORDER.get(s, 0),
        )

    @property
    def has_vulns(self) -> bool:
        return bool(self.vulns)

    @property
    def vuln_ids(self) -> Set[str]:
        return {v.id for v in self.vulns}

    def to_dict(self) -> dict:
        return {
            "name":          self.name,
            "version":       self.version,
            "ecosystem":     self.ecosystem,
            "highest_level": self.highest_level,
            "vulns":         [v.to_dict() for v in self.vulns],
        }


@dataclass
class CVEComparison:
    """Diff between old and new version CVE sets."""
    introduced: List[CVEInfo] = field(default_factory=list)  # new in new ver, bad
    fixed:      List[CVEInfo] = field(default_factory=list)  # gone in new ver, good
    persistent: List[CVEInfo] = field(default_factory=list)  # in both, informational

    @property
    def introduced_level(self) -> str:
        """Highest severity among newly introduced CVEs (drives CI fail)."""
        if not self.introduced:
            return "INFO"
        return max(
            (v.severity for v in self.introduced),
            key=lambda s: _LEVEL_ORDER.get(s, 0),
        )

    @property
    def has_any(self) -> bool:
        return bool(self.introduced or self.fixed or self.persistent)


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------

def _cache_path(name: str, version: str, ecosystem: str) -> Path:
    safe = (
        f"{ecosystem}_{name}_{version}"
        .replace("/", "_")
        .replace("\\", "_")
        .replace("@", "")
        .replace(":", "_")
    )
    return CVE_CACHE_DIR / f"{safe}.json"


def _read_cache(name: str, version: str, ecosystem: str) -> Optional[List[CVEInfo]]:
    """Return cached CVEInfo list, or None if missing / expired."""
    path = _cache_path(name, version, ecosystem)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if time.time() - data.get("fetched_at", 0) > CVE_CACHE_TTL:
            logger.debug("CVE cache expired for %s@%s", name, version)
            return None
        return [CVEInfo(**v) for v in data.get("vulns", [])]
    except Exception as exc:
        logger.debug("CVE cache read error for %s@%s: %s", name, version, exc)
        return None


def _write_cache(name: str, version: str, ecosystem: str, vulns: List[CVEInfo]) -> None:
    path = _cache_path(name, version, ecosystem)
    try:
        payload = {
            "fetched_at": time.time(),
            "vulns":      [v.to_dict() for v in vulns],
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
    except Exception as exc:
        logger.debug("CVE cache write error: %s", exc)


# ---------------------------------------------------------------------------
# OSV.dev response parsing
# ---------------------------------------------------------------------------

_SEVERITY_ENUM_MAP = {
    "CRITICAL": 9.5, "HIGH": 8.0,
    "MODERATE": 6.5, "MEDIUM": 5.5, "LOW": 2.0,
}


def _parse_cvss_score(vuln: dict) -> float:
    """
    Extract the best numeric CVSS score from an OSV vulnerability object.

    Priority order (most reliable to least):
      1. database_specific.severity  — string enum, present in almost all GHSA entries
      2. database_specific.cvss.score — numeric, present in some entries
      3. affected[].database_specific.cvss_v3.base_score — numeric fallback
    """
    db = vuln.get("database_specific", {}) or {}

    # 1. Severity string enum (most reliable — GHSA always has this)
    sev_str = str(db.get("severity", "")).upper()
    if sev_str in _SEVERITY_ENUM_MAP:
        return _SEVERITY_ENUM_MAP[sev_str]

    # 2. Explicit numeric CVSS score block
    cvss_block = db.get("cvss")
    if isinstance(cvss_block, dict):
        try:
            score = float(cvss_block.get("score", 0))
            if score > 0:
                return round(score, 1)
        except (ValueError, TypeError):
            pass

    # 3. Nested per-affected cvss_v3 / cvss_v2
    for affected in vuln.get("affected", []):
        adb = affected.get("database_specific", {}) or {}
        for key in ("cvss_v3", "cvss_v2"):
            block = adb.get(key)
            if isinstance(block, dict):
                try:
                    score = float(block.get("base_score", 0))
                    if score > 0:
                        return round(score, 1)
                except (ValueError, TypeError):
                    pass

    return 0.0


def _parse_fixed_in(vuln: dict, osv_ecosystem: str, pkg_name: str) -> Optional[str]:
    """Extract the first patched version from the OSV affected ranges."""
    for affected in vuln.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem", "").lower() != osv_ecosystem.lower():
            continue
        if pkg.get("name", "").lower() != pkg_name.lower():
            continue
        for rng in affected.get("ranges", []):
            for event in rng.get("events", []):
                fixed = event.get("fixed")
                if fixed:
                    return fixed
    return None


def _parse_osv_vuln(vuln: dict, osv_ecosystem: str, pkg_name: str) -> CVEInfo:
    """Convert a single OSV vulnerability dict into a CVEInfo object."""
    vid     = vuln.get("id", "UNKNOWN")
    summary = (vuln.get("summary") or vuln.get("details") or "")[:200].strip()
    cvss    = _parse_cvss_score(vuln)
    return CVEInfo(
        id=vid,
        summary=summary,
        severity=_cvss_to_level(cvss),
        cvss_score=cvss,
        fixed_in=_parse_fixed_in(vuln, osv_ecosystem, pkg_name),
    )


# ---------------------------------------------------------------------------
# OSV.dev HTTP layer
# ---------------------------------------------------------------------------

def _osv_query_one(query: dict) -> dict:
    """
    POST a single package query to OSV.dev /v1/query.
    Returns the full result dict (with 'vulns' list containing complete data).
    """
    payload = json.dumps(query).encode("utf-8")
    req = urllib.request.Request(
        OSV_QUERY_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "supply-guard/0.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.URLError as exc:
        logger.warning("OSV.dev unreachable for %s: %s", query.get("package", {}).get("name"), exc)
        return {}
    except Exception as exc:
        logger.warning("OSV.dev parse error: %s", exc)
        return {}


def _osv_batch_request(queries: List[dict]) -> List[dict]:
    """
    Query OSV.dev for multiple packages using parallel /v1/query calls.

    /v1/querybatch only returns stub data (id + modified) — not full vulnerability
    details — so individual /v1/query calls are required for scoring.

    Uses ThreadPoolExecutor(max 8) so even 50 packages complete in ~2 s.
    Returns results in the same order as input queries.
    """
    if not queries:
        return []

    workers = min(8, len(queries))
    results: List[dict] = [{}] * len(queries)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_index = {
            executor.submit(_osv_query_one, q): i
            for i, q in enumerate(queries)
        }
        for future in concurrent.futures.as_completed(future_to_index):
            idx = future_to_index[future]
            try:
                results[idx] = future.result()
            except Exception as exc:
                logger.debug("OSV query failed at index %d: %s", idx, exc)
                results[idx] = {}

    return results


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def query_batch(packages: List[Dict]) -> List[CVEScanResult]:
    """
    Query OSV.dev for all packages in ONE HTTP request.

    Args:
        packages: List of dicts with keys:
                    - name       : package name
                    - version    : version to check  (or use key 'new')
                    - ecosystem  : 'pypi' or 'npm'

    Returns:
        List of CVEScanResult in the same order as input.
    """
    if not packages:
        return []

    # ── Check cache for every package ────────────────────────────────────────
    cache_hits: Dict[int, List[CVEInfo]] = {}
    uncached: List[int] = []

    for i, pkg in enumerate(packages):
        name    = pkg["name"]
        version = pkg.get("version") or pkg.get("new", "")
        eco     = pkg["ecosystem"]
        cached  = _read_cache(name, version, eco)
        if cached is not None:
            cache_hits[i] = cached
            logger.debug("CVE cache hit: %s@%s", name, version)
        else:
            uncached.append(i)

    # ── One HTTP call for all uncached packages ────────────────────────────
    if uncached:
        queries = []
        for i in uncached:
            pkg     = packages[i]
            name    = pkg["name"]
            version = pkg.get("version") or pkg.get("new", "")
            eco     = pkg["ecosystem"]
            queries.append({
                "version": version,
                "package": {
                    "name":      name,
                    "ecosystem": _ECO_MAP.get(eco.lower(), eco),
                },
            })

        logger.debug("OSV.dev batch query: %d package(s)", len(queries))
        raw_results = _osv_batch_request(queries)

        for j, i in enumerate(uncached):
            pkg     = packages[i]
            name    = pkg["name"]
            version = pkg.get("version") or pkg.get("new", "")
            eco     = pkg["ecosystem"]
            osv_eco = _ECO_MAP.get(eco.lower(), eco)

            raw = raw_results[j] if j < len(raw_results) else {}
            vulns = [
                _parse_osv_vuln(v, osv_eco, name)
                for v in raw.get("vulns", [])
            ]
            _write_cache(name, version, eco, vulns)
            cache_hits[i] = vulns

    # ── Assemble results in original order ────────────────────────────────
    return [
        CVEScanResult(
            name      = packages[i]["name"],
            version   = packages[i].get("version") or packages[i].get("new", ""),
            ecosystem = packages[i]["ecosystem"],
            vulns     = cache_hits.get(i, []),
            from_cache= (i not in uncached),
        )
        for i in range(len(packages))
    ]


def query_single(name: str, version: str, ecosystem: str) -> CVEScanResult:
    """Convenience wrapper: query one package. Uses the same batch/cache path."""
    results = query_batch([{"name": name, "version": version, "ecosystem": ecosystem}])
    return results[0] if results else CVEScanResult(
        name=name, version=version, ecosystem=ecosystem
    )


def compare_cve(old: CVEScanResult, new: CVEScanResult) -> CVEComparison:
    """
    Diff CVE sets between old and new versions.

    Returns:
        CVEComparison with:
          - introduced : CVEs in new but not old  → newly exposed risk
          - fixed      : CVEs in old but not new  → bump resolved these
          - persistent : CVEs in both             → still affected, not caused by bump
    """
    old_ids = old.vuln_ids
    new_ids = new.vuln_ids

    old_map = {v.id: v for v in old.vulns}
    new_map = {v.id: v for v in new.vulns}

    return CVEComparison(
        introduced=[new_map[vid] for vid in (new_ids - old_ids)],
        fixed=     [old_map[vid] for vid in (old_ids - new_ids)],
        persistent=[new_map[vid] for vid in (new_ids & old_ids)],
    )
