"""
risk.py - Behavior-change detection engine with context-aware scoring.

Architecture
============
The engine operates in three passes:

  Pass 1 — Novelty filter
    For each rule that matches in the diff's added lines, check whether the
    same pattern already appeared in the OLD version's full source.
    If it did → existing behavior, skip it.
    If it didn't → genuinely new behavior, score it.

  Pass 2 — Context modifiers
    Reduce or eliminate scores for patterns that are *expected* in certain
    contexts:
      - Build tools (esbuild, webpack) → shell_exec/fs/env → score 0
      - HTTP clients (axios, requests) → http_outbound → score 0
      - Outbound URLs pointing to trusted registries/CDNs → score reduced
      - install script doing binary download → score reduced

  Pass 3 — Combination bonus
    Certain pattern *combinations* are stronger signals than individual hits.
    e.g. eval() + base64 together indicates an obfuscated payload.
    A combo bonus is added AFTER individual scores are computed.

Result
======
  - RiskResult.score        : final integer score
  - RiskResult.level        : LOW / MEDIUM / HIGH / CRITICAL
  - RiskResult.confidence   : 0-100 % estimate of true maliciousness
  - RiskResult.new_behaviors: list of human-readable descriptions (new only)
  - RiskResult.skipped      : count of patterns that existed in old version
"""

import re
import logging
from dataclasses import dataclass, field
from typing import List, Tuple, Dict, Optional, Set

from supply_guard.core import context as ctx

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Rule definitions
# ---------------------------------------------------------------------------
# Each rule: (regex_pattern, base_score, description, category)
#
# Categories drive context reduction:
#   shell_exec      subprocess / child_process
#   code_exec       eval / exec / new Function / vm
#   obfuscation     base64 decode / string encoding tricks
#   http_outbound   fetch / requests.get/post / axios
#   env_access      process.env / os.environ
#   fs_access       reading files (low risk alone)
#   fs_write        writing / deleting files
#   network_raw     raw sockets
#   install_script  postinstall / preinstall hooks
#   dynamic_import  __import__ / importlib
#   native_code     ctypes / cffi
# ---------------------------------------------------------------------------

PYPI_RULES: List[Tuple[str, int, str, str]] = [
    (r"subprocess\.Popen|subprocess\.run|subprocess\.call",  3, "shell command execution",       "shell_exec"),
    (r"os\.system\s*\(",                                     3, "os.system call",                "shell_exec"),
    (r"\beval\s*\(",                                         4, "eval() usage",                  "code_exec"),
    (r"\bexec\s*\(",                                         3, "exec() usage",                  "code_exec"),
    (r"base64\.b64decode|base64\.decodebytes",               2, "base64 decoding",               "obfuscation"),
    (r"requests\.post\s*\(",                                 2, "outbound HTTP POST",             "http_outbound"),
    (r"requests\.get\s*\(",                                  1, "outbound HTTP GET",              "http_outbound"),
    (r"urllib\.request\.urlopen",                            1, "urlopen call",                   "http_outbound"),
    (r"socket\.connect\s*\(",                                2, "raw socket connection",          "network_raw"),
    (r"__import__\s*\(",                                     2, "dynamic import (__import__)",    "dynamic_import"),
    (r"importlib\.import_module",                            2, "dynamic import (importlib)",     "dynamic_import"),
    (r"ctypes\.",                                            2, "ctypes native-code access",      "native_code"),
    (r"open\s*\(.+['\"]w['\"]",                             1, "file write operation",           "fs_write"),
    (r"shutil\.(rmtree|move|copy)\s*\(",                    1, "file system manipulation",       "fs_write"),
    (r"setup\s*\(.*cmdclass",                               2, "setup.py cmdclass override",     "install_script"),
]

NPM_RULES: List[Tuple[str, int, str, str]] = [
    (r"require\s*\(\s*['\"]child_process['\"]",              3, "child_process import",          "shell_exec"),
    (r"child_process\.(exec|spawn|execFile|fork)\s*\(",      3, "shell command execution",       "shell_exec"),
    (r"\beval\s*\(",                                         4, "eval() usage",                  "code_exec"),
    (r"new\s+Function\s*\(",                                 3, "Function constructor (eval)",    "code_exec"),
    (r"vm\.(runInThisContext|runInNewContext)\s*\(",          3, "vm sandbox bypass",             "code_exec"),
    (r"Buffer\.from\s*\(.+['\"]base64['\"]",                 2, "base64 decoding",               "obfuscation"),
    (r"\.toString\s*\(\s*['\"]hex['\"]",                     1, "hex encoding",                  "obfuscation"),
    (r"fetch\s*\(|axios\.(get|post|put|delete|request)\s*\(", 2, "outbound HTTP request",        "http_outbound"),
    (r"http\.request\s*\(|https\.request\s*\(",              2, "outbound HTTP (node built-in)", "http_outbound"),
    (r"process\.env\b",                                      2, "environment variable access",    "env_access"),
    (r"require\s*\(\s*['\"]fs['\"]",                         1, "fs module import",              "fs_access"),
    (r"fs\.(writeFile|appendFile|unlink|rmdir|rm)\s*\(",     2, "file system write/delete",      "fs_write"),
    (r"require\s*\(\s*['\"]net['\"]|require\s*\(\s*['\"]dgram['\"]", 2, "raw socket networking", "network_raw"),
    (r"\"postinstall\"|\"preinstall\"",                      5, "install lifecycle script",       "install_script"),
    (r"require\s*\(\s*['\"]crypto['\"]",                     1, "crypto module import",          "crypto"),
    (r"\b(curl|wget)\s+https?://",                           2, "shell download command",         "http_outbound"),
]

# ---------------------------------------------------------------------------
# Combination bonus rules
# ---------------------------------------------------------------------------
# (set_of_categories_that_must_all_match, bonus_score, description)

COMBO_RULES: List[Tuple[frozenset, int, str]] = [
    (frozenset({"code_exec", "obfuscation"}),        4, "obfuscated code execution"),
    (frozenset({"shell_exec", "obfuscation"}),        4, "obfuscated shell command"),
    (frozenset({"http_outbound", "env_access"}),      3, "potential credential exfiltration"),
    (frozenset({"install_script", "http_outbound"}),  4, "install-time network backdoor"),
    (frozenset({"shell_exec", "http_outbound"}),      3, "remote code execution pattern"),
    (frozenset({"code_exec", "env_access"}),          3, "dynamic code reading env secrets"),
    (frozenset({"obfuscation", "env_access", "http_outbound"}), 5, "encoded credential theft"),
]

# ---------------------------------------------------------------------------
# Score → risk level mapping
# ---------------------------------------------------------------------------

RISK_LEVELS: List[Tuple[int, str]] = [
    (10, "CRITICAL"),
    (6,  "HIGH"),
    (3,  "MEDIUM"),
    (0,  "LOW"),
]

LEVEL_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def score_to_level(score: int) -> str:
    for threshold, level in RISK_LEVELS:
        if score >= threshold:
            return level
    return "LOW"


# ---------------------------------------------------------------------------
# Result dataclass
# ---------------------------------------------------------------------------

@dataclass
class RiskResult:
    name: str
    old_version: str
    new_version: str
    ecosystem: str
    score: int
    level: str
    confidence: int = 0                                          # 0-100
    matched_rules: List[Tuple[str, int, str, str]] = field(default_factory=list)
    combo_hits: List[Tuple[str, int]] = field(default_factory=list)  # (desc, bonus)
    new_behaviors: List[str] = field(default_factory=list)       # human-readable
    skipped_existing: int = 0                                    # patterns in old version too
    diff_excerpt: str = ""
    has_old_source: bool = False

    @property
    def summary(self) -> str:
        if self.new_behaviors:
            return "; ".join(self.new_behaviors)
        return "No new suspicious behavior detected"

    def to_dict(self) -> Dict:
        return {
            "name":             self.name,
            "old":              self.old_version,
            "new":              self.new_version,
            "ecosystem":        self.ecosystem,
            "score":            self.score,
            "level":            self.level,
            "confidence":       self.confidence,
            "new_behaviors":    self.new_behaviors,
            "skipped_existing": self.skipped_existing,
            "summary":          self.summary,
        }


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _extract_added_lines(diff_text: str) -> str:
    """Extract only the added (+) lines from a unified diff."""
    lines = []
    for line in diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            lines.append(line[1:])
    return "\n".join(lines)


def _is_newly_introduced(pattern: str, old_source: str) -> bool:
    """
    Return True if the pattern does NOT appear in the old source.
    When old_source is empty (no old version available), always returns True
    so that scoring still proceeds — context modifiers handle the noise.
    """
    if not old_source:
        return True
    try:
        return not bool(re.search(pattern, old_source, re.IGNORECASE | re.MULTILINE))
    except re.error:
        return True


def _apply_context(
    base_score: int,
    category: str,
    added_text: str,
    name: str,
    ecosystem: str,
    has_old_source: bool,
) -> int:
    """
    Apply context modifiers to a base score.

    Returns the effective score (may be 0 if context fully explains the pattern).
    """
    score = base_score

    # ── Build tool context ────────────────────────────────────────────────
    # Build tools legitimately use shell, fs, and env — reduce these to 0.
    if ctx.is_build_tool(name, ecosystem):
        if category in ("shell_exec", "fs_access", "fs_write", "env_access", "native_code"):
            logger.debug(
                "Context reduction: %s is a build tool; '%s' pattern not scored",
                name, category,
            )
            return 0

    # ── HTTP client context ───────────────────────────────────────────────
    if ctx.is_http_client(name, ecosystem):
        if category == "http_outbound":
            return 0

    # ── Domain-aware HTTP scoring ─────────────────────────────────────────
    if category == "http_outbound":
        if ctx.all_domains_trusted(added_text):
            # All detected URLs point to trusted registries/CDNs
            score = max(0, score - 2)
            logger.debug("Domain reduction: all URLs trusted, score reduced by 2")
        elif not ctx.has_unknown_domain(added_text):
            # No URLs found (can't tell where it calls)
            score = max(0, score - 1)

    # ── Install script context ────────────────────────────────────────────
    if category == "install_script":
        if ctx.is_binary_download_pattern(added_text) and ctx.all_domains_trusted(added_text):
            # Common pattern: native addon downloading a platform binary
            score = max(1, score - 3)
            logger.debug("Context reduction: binary download from trusted domain")

    # ── No old source penalty ─────────────────────────────────────────────
    # When we have no old version to compare, the entire package source is
    # treated as "new". Apply a small dampener to reduce noise, but DO NOT
    # suppress genuinely high-risk patterns (code_exec, obfuscation stay).
    if not has_old_source and category in ("fs_access", "env_access", "crypto"):
        score = max(0, score - 1)

    return score


def _calculate_confidence(
    score: int,
    matched_categories: Set[str],
    combo_count: int,
    has_old_source: bool,
) -> int:
    """
    Estimate confidence that a finding is truly malicious (0-100).

    Higher score + more diverse categories + combo hits + old-source comparison
    all increase confidence.
    """
    if score == 0:
        return 0

    # Base: score drives most of confidence
    base = min(score * 6, 50)

    # Diversity: more different categories = more likely intentional
    diversity_bonus = min(len(matched_categories) * 5, 20)

    # Combination hits are strong signals
    combo_bonus = min(combo_count * 8, 24)

    # Comparing against old source is authoritative: if we KNOW the pattern
    # is new, confidence jumps significantly
    novelty_bonus = 12 if has_old_source else 4

    return min(base + diversity_bonus + combo_bonus + novelty_bonus, 98)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def score_diff(
    name: str,
    old_version: str,
    new_version: str,
    ecosystem: str,
    diff_text: str,
    old_source_text: str = "",
) -> RiskResult:
    """
    Score a dependency version change for suspicious behavior.

    Args:
        name:           Package name.
        old_version:    Old version string.
        new_version:    New version string.
        ecosystem:      'pypi' or 'npm'.
        diff_text:      Unified diff between old and new versions.
        old_source_text: Full concatenated source of the OLD version.
                         Used to filter out patterns that already existed.
                         Pass "" when no old version is available.

    Returns:
        RiskResult with score, level, confidence, and new_behaviors list.
    """
    rules: List[Tuple[str, int, str, str]] = (
        PYPI_RULES if ecosystem == "pypi" else NPM_RULES
    )
    has_old_source = bool(old_source_text.strip())
    added_text = _extract_added_lines(diff_text)

    if not added_text.strip():
        logger.debug("No added lines to score for %s@%s", name, new_version)
        return RiskResult(
            name=name,
            old_version=old_version,
            new_version=new_version,
            ecosystem=ecosystem,
            score=0,
            level="LOW",
            confidence=0,
            has_old_source=has_old_source,
        )

    # ── Pass 1 + 2: Novelty filter + Context modifiers ─────────────────────
    matched: List[Tuple[str, int, str, str]] = []
    skipped_existing = 0

    for pattern, base_score, description, category in rules:
        # Must appear in newly added lines
        try:
            if not re.search(pattern, added_text, re.IGNORECASE | re.MULTILINE):
                continue
        except re.error:
            continue

        # Pass 1 — Novelty: skip if this pattern already existed in old version
        if not _is_newly_introduced(pattern, old_source_text):
            skipped_existing += 1
            logger.debug(
                "SKIPPED (existing): '%s' already in %s@%s", description, name, old_version
            )
            continue

        # Pass 2 — Context: reduce score based on package role and URL targets
        effective_score = _apply_context(
            base_score, category, added_text, name, ecosystem, has_old_source
        )

        if effective_score <= 0:
            logger.debug(
                "SKIPPED (context): '%s' score reduced to 0 for %s", description, name
            )
            continue

        matched.append((pattern, effective_score, description, category))

    # ── Pass 3 — Combination bonus ─────────────────────────────────────────
    matched_categories: Set[str] = {cat for _, _, _, cat in matched}
    combo_hits: List[Tuple[str, int]] = []

    for required_cats, bonus, combo_desc in COMBO_RULES:
        if required_cats.issubset(matched_categories):
            combo_hits.append((combo_desc, bonus))
            logger.debug("Combo hit: %s (+%d)", combo_desc, bonus)

    # ── Final score ────────────────────────────────────────────────────────
    individual_score = sum(s for _, s, _, _ in matched)
    combo_score      = sum(b for _, b in combo_hits)
    total_score      = individual_score + combo_score

    level      = score_to_level(total_score)
    confidence = _calculate_confidence(
        total_score, matched_categories, len(combo_hits), has_old_source
    )

    # Build human-readable new behavior list
    new_behaviors: List[str] = [desc for _, _, desc, _ in matched]
    new_behaviors += [desc for desc, _ in combo_hits]

    excerpt = added_text[:500] + ("..." if len(added_text) > 500 else "")

    logger.info(
        "%s@%s -> %s | score=%d level=%s confidence=%d%% | new=%s skipped=%d",
        name, old_version, new_version,
        total_score, level, confidence,
        [desc for _, _, desc, _ in matched],
        skipped_existing,
    )

    return RiskResult(
        name=name,
        old_version=old_version,
        new_version=new_version,
        ecosystem=ecosystem,
        score=total_score,
        level=level,
        confidence=confidence,
        matched_rules=matched,
        combo_hits=combo_hits,
        new_behaviors=new_behaviors,
        skipped_existing=skipped_existing,
        diff_excerpt=excerpt,
        has_old_source=has_old_source,
    )


def should_fail_ci(result: RiskResult, fail_on: str = "high") -> bool:
    """Return True if the result level meets or exceeds the fail threshold."""
    result_rank    = LEVEL_ORDER.get(result.level.upper(), 0)
    threshold_rank = LEVEL_ORDER.get(fail_on.upper(), 2)
    return result_rank >= threshold_rank
