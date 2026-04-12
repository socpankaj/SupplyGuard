"""
cli.py - Command-line interface for SupplyGuard.

Usage:
    supply-guard scan      [--base main] [--fail-on high] [--slack-webhook URL]
    supply-guard ci        [--base main] [--fail-on high] [--slack-webhook URL]
    supply-guard full-scan [--path .] [--fail-on high]
    supply-guard diff-only <pkg> <old_version> <new_version> <ecosystem>

Scan mode differences
=====================
  scan / ci    Git-diff mode: only changed packages.
               Runs BOTH CVE lookup (new + old versions) AND diff behaviour analysis
               in parallel — no extra latency cost.

  full-scan    No-git mode: reads dependency files directly.
               Runs CVE lookup ONLY via OSV.dev (single batch HTTP call, < 2 s).
               No package downloads, no heuristic diff noise.

  diff-only    Manual inspection of a single version pair.
               Shows CVE status + diff behaviour analysis.
"""

import sys
import os
import json
import logging
import argparse
import time
import concurrent.futures
from typing import Dict, List, Optional, Tuple
from pathlib import Path

# ---------------------------------------------------------------------------
# Bootstrap logging
# ---------------------------------------------------------------------------

def _setup_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        level=level,
        stream=sys.stderr,
    )
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("charset_normalizer").setLevel(logging.WARNING)


logger = logging.getLogger("supply_guard.cli")

from supply_guard.core.detector import detect_changes
from supply_guard.core.fetcher import fetch_packages_parallel, fetch_package
from supply_guard.core.diff import generate_diff, read_source_text
from supply_guard.core.risk import score_diff, should_fail_ci, RiskResult
from supply_guard.core.reader import discover_and_read
from supply_guard.core import cve as cve_module
from supply_guard.core.cve import CVEScanResult, CVEComparison, CVEInfo
from supply_guard.core import llm as llm_module
from supply_guard.integrations.slack import send_alerts_for_results


# ---------------------------------------------------------------------------
# ANSI colour helpers
# ---------------------------------------------------------------------------

def _supports_color() -> bool:
    return (
        sys.stdout.isatty()
        and os.environ.get("NO_COLOR") is None
        and os.environ.get("TERM") != "dumb"
    )

_USE_COLOR = _supports_color()

_COLOR = {
    "RESET":  "\033[0m",
    "BOLD":   "\033[1m",
    "RED":    "\033[91m",
    "ORANGE": "\033[33m",
    "YELLOW": "\033[93m",
    "GREEN":  "\033[92m",
    "CYAN":   "\033[96m",
    "GREY":   "\033[90m",
    "BLUE":   "\033[94m",
}


def _c(text: str, *codes: str) -> str:
    if not _USE_COLOR:
        return text
    prefix = "".join(_COLOR.get(c, "") for c in codes)
    return f"{prefix}{text}{_COLOR['RESET']}"


LEVEL_STYLE = {
    "LOW":      ("GREEN",),
    "MEDIUM":   ("YELLOW",),
    "HIGH":     ("ORANGE", "BOLD"),
    "CRITICAL": ("RED", "BOLD"),
    "INFO":     ("GREY",),
}

_LEVEL_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _max_level(a: str, b: str) -> str:
    return a if _LEVEL_ORDER.get(a, 0) >= _LEVEL_ORDER.get(b, 0) else b


# ---------------------------------------------------------------------------
# Output helpers — CVE section
# ---------------------------------------------------------------------------

def _print_cve_section(comparison: Optional[CVEComparison]) -> None:
    """Print the CVE block inside a scan result."""
    if comparison is None:
        return

    if not comparison.has_any:
        print(f"  {_c('CVE status', 'BOLD')}  : {_c('Clean — no known vulnerabilities', 'GREEN')}")
        return

    print(f"  {_c('CVE status', 'BOLD')}  :")
    for v in comparison.introduced:
        sty = LEVEL_STYLE.get(v.severity, ())
        tag = _c("  INTRODUCED", "RED", "BOLD")
        print(f"  {tag}  {_c(v.id, 'BOLD')}  [{_c(v.severity, *sty)}]")
        if v.summary:
            print(f"              {v.summary}")
        if v.fixed_in:
            print(f"              Fixed in: {v.fixed_in}")

    for v in comparison.fixed:
        sty = LEVEL_STYLE.get(v.severity, ())
        tag = _c("  FIXED     ", "GREEN", "BOLD")
        print(f"  {tag}  {_c(v.id, 'BOLD')}  [{_c(v.severity, *sty)}]")
        if v.summary:
            print(f"              {v.summary}")

    for v in comparison.persistent:
        sty = LEVEL_STYLE.get(v.severity, ())
        tag = _c("  PERSISTS  ", "ORANGE")
        print(f"  {tag}  {_c(v.id, 'BOLD')}  [{_c(v.severity, *sty)}]  (still affected)")


def _print_cve_only(cve_result: CVEScanResult) -> None:
    """Print a standalone CVE result (full-scan mode)."""
    print(f"\n  {'─' * 56}")
    print(f"  {_c(cve_result.name, 'BOLD')}  {cve_result.version}  ({cve_result.ecosystem})")

    if not cve_result.has_vulns:
        print(f"    {_c('Clean', 'GREEN')} — no known vulnerabilities")
        return

    for v in sorted(cve_result.vulns, key=lambda x: _LEVEL_ORDER.get(x.severity, 0), reverse=True):
        sty = LEVEL_STYLE.get(v.severity, ())
        print(f"    {_c('■', *sty)} {_c(v.id, 'BOLD')}  "
              f"[{_c(v.severity, *sty)}]  {v.summary}")
        if v.fixed_in:
            print(f"      {_c('Fix available:', 'CYAN')} upgrade to {v.fixed_in}")


# ---------------------------------------------------------------------------
# Output helpers — diff result section
# ---------------------------------------------------------------------------

def _print_result(
    result: RiskResult,
    llm_analysis: Optional[dict] = None,
    comparison: Optional[CVEComparison] = None,
) -> None:
    """Print a complete scan result (diff mode, with optional CVE block)."""
    # Effective level = max(diff level, CVE introduced level)
    cve_level    = comparison.introduced_level if comparison else "INFO"
    eff_level    = _max_level(result.level, cve_level)
    styles       = LEVEL_STYLE.get(eff_level, ())
    level_str    = _c(f"[{eff_level}]", *styles)

    print(f"\n  {'─' * 56}")
    print(f"  {_c('Package', 'BOLD')}  : {_c(result.name, 'BOLD')}  ({result.ecosystem})")
    print(f"  {_c('Change', 'BOLD')}   : {result.old_version} -> {result.new_version}")
    print()

    # CVE block
    _print_cve_section(comparison)
    print()

    # Diff analysis block
    if result.new_behaviors:
        print(f"  {_c('Diff analysis', 'BOLD')}: NEW behavior detected")
        for behavior in result.new_behaviors:
            bullet = _c("  •", "ORANGE" if eff_level in ("HIGH", "CRITICAL") else "YELLOW")
            print(f"  {bullet} {behavior}")
    else:
        print(f"  {_c('Diff analysis', 'BOLD')}: {_c('No new suspicious behavior', 'GREEN')}")

    if result.skipped_existing:
        print(
            f"\n  {_c(f'({result.skipped_existing} pattern(s) already in old version — skipped)', 'GREY')}"
        )

    print()
    print(f"  {_c('Risk', 'BOLD')}     : {level_str}   Score: {result.score}")
    print(f"  {_c('Confidence', 'BOLD')}: {result.confidence}%")

    action_map = {
        "CRITICAL": _c("BLOCKED", "RED", "BOLD"),
        "HIGH":     _c("BLOCKED", "RED", "BOLD"),
        "MEDIUM":   _c("FLAGGED", "YELLOW"),
        "LOW":      _c("PASS",    "GREEN"),
        "INFO":     _c("PASS",    "GREEN"),
    }
    print(f"  {_c('Action', 'BOLD')}   : {action_map.get(eff_level, 'PASS')}")

    if llm_analysis:
        verdict = llm_analysis.get("verdict", "?")
        conf    = llm_analysis.get("confidence", "?")
        reason  = llm_analysis.get("reason", "")
        rec     = llm_analysis.get("recommendation", "?")
        print(f"\n  {_c('LLM', 'BOLD')}      : {verdict} ({conf} confidence) -> {rec}")
        if reason:
            print(f"             {reason}")


def _print_summary(
    results: List[RiskResult],
    comparisons: Dict[str, CVEComparison],
    elapsed: float,
    fail_on: str,
) -> None:
    """Summary block for scan / ci mode."""
    counts: Dict[str, int] = {}
    blocked_names: List[str] = []

    for r in results:
        cmp = comparisons.get(r.name)
        cve_level = cmp.introduced_level if cmp else "INFO"
        eff_level = _max_level(r.level, cve_level)
        counts[eff_level] = counts.get(eff_level, 0) + 1
        if _effective_should_fail(r, cmp, fail_on):
            blocked_names.append(f"{r.name} [{eff_level}]")

    cve_fixed_count = sum(
        1 for cmp in comparisons.values() if cmp and cmp.fixed
    )
    cve_new_count = sum(
        1 for cmp in comparisons.values() if cmp and cmp.introduced
    )

    print("\n" + "─" * 60)
    print(_c("  SCAN SUMMARY", "BOLD"))
    print("─" * 60)
    print(f"  Packages scanned : {len(results)}")
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if level in counts:
            sty = LEVEL_STYLE.get(level, ())
            print(f"  {level:8}         : {_c(str(counts[level]), *sty)}")
    if cve_new_count:
        print(f"  CVEs introduced  : {_c(str(cve_new_count), 'RED', 'BOLD')}")
    if cve_fixed_count:
        print(f"  CVEs fixed       : {_c(str(cve_fixed_count), 'GREEN')}")
    print(f"  Elapsed          : {elapsed:.1f}s")
    print(f"  Fail threshold   : {fail_on.upper()}")
    if blocked_names:
        print(_c(f"\n  ACTION: BLOCKED ({len(blocked_names)} package(s))", "RED", "BOLD"))
        for name in blocked_names:
            print(f"    - {name}")
    else:
        print(_c("\n  ACTION: PASS", "GREEN", "BOLD"))
    print("─" * 60)


def _effective_should_fail(
    result: RiskResult,
    comparison: Optional[CVEComparison],
    fail_on: str,
) -> bool:
    """Return True if diff score OR introduced CVEs meet the fail threshold."""
    if should_fail_ci(result, fail_on):
        return True
    if comparison and comparison.introduced:
        cve_level = comparison.introduced_level
        return _LEVEL_ORDER.get(cve_level, 0) >= _LEVEL_ORDER.get(fail_on.upper(), 2)
    return False


# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------

def _load_config(config_path: Optional[str] = None) -> dict:
    path = Path(config_path) if config_path else Path("config.yaml")
    if not path.exists():
        return {}
    try:
        import yaml  # type: ignore
        with open(path) as f:
            return yaml.safe_load(f) or {}
    except ImportError:
        logger.debug("pyyaml not installed; skipping config.yaml")
        return {}
    except Exception as exc:
        logger.warning("Could not load config: %s", exc)
        return {}


# ---------------------------------------------------------------------------
# scan / ci pipeline
# ---------------------------------------------------------------------------

def run_scan(
    base_branch: str = "main",
    fail_on: str = "high",
    slack_webhook: Optional[str] = None,
    llm_backend: Optional[str] = None,
    llm_model: Optional[str] = None,
    output_json: bool = False,
    diff_text: Optional[str] = None,
    max_workers: int = 6,
) -> int:
    """
    Git-diff scan: detect changed packages, run CVE lookup + diff analysis.

    CVE batch query runs in a background thread while packages are downloading
    so there is zero additional latency from the CVE step.

    Returns:
        0  all packages safe
        1  one or more packages blocked
    """
    start = time.time()

    # ── Step 1: Detect changed packages ──────────────────────────────────────
    logger.info("Detecting dependency changes against '%s'...", base_branch)
    changes = detect_changes(base_branch=base_branch, diff_text=diff_text)

    if not changes:
        print(_c("  No dependency changes detected.", "GREY"))
        return 0

    print(f"\n{_c('SupplyGuard', 'BOLD')} — scanning {len(changes)} dependency change(s)\n")
    for ch in changes:
        print(f"  {_c('->', 'CYAN')} {ch['name']} ({ch['ecosystem']})  "
              f"{ch['old']} -> {ch['new']}")

    # ── Step 2: Fetch packages + CVE query IN PARALLEL ────────────────────────
    # Build CVE queries for both old AND new versions (one batch call)
    cve_queries = []
    for ch in changes:
        if ch["old"] not in ("unknown", "", None):
            cve_queries.append({"name": ch["name"], "version": ch["old"], "ecosystem": ch["ecosystem"]})
        cve_queries.append({"name": ch["name"], "version": ch["new"], "ecosystem": ch["ecosystem"]})

    print(f"\n{_c('Fetching packages + CVE data...', 'GREY')}")

    # Launch CVE query in background thread
    cve_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    cve_future = cve_executor.submit(cve_module.query_batch, cve_queries)

    # Fetch package sources (blocking, but the CVE query runs alongside)
    fetched = fetch_packages_parallel(changes, max_workers=max_workers)

    # Collect CVE results (should already be done)
    try:
        cve_results_flat = cve_future.result(timeout=30)
    except Exception as exc:
        logger.warning("CVE lookup failed: %s — continuing without CVE data", exc)
        cve_results_flat = []
    finally:
        cve_executor.shutdown(wait=False)

    # Map (name, version, ecosystem) -> CVEScanResult
    cve_map: Dict[Tuple[str, str, str], CVEScanResult] = {}
    for res in cve_results_flat:
        cve_map[(res.name, res.version, res.ecosystem)] = res

    # ── Step 3: Diff + Score + combine with CVE ───────────────────────────────
    print(_c("Analyzing diffs...", "GREY"))
    results: List[RiskResult] = []
    comparisons: Dict[str, CVEComparison] = {}

    for change in changes:
        name    = change["name"]
        old_ver = change["old"]
        new_ver = change["new"]
        eco     = change["ecosystem"]

        old_path = fetched.get((name, old_ver, eco))
        new_path = fetched.get((name, new_ver, eco))

        old_source_text  = read_source_text(old_path)
        diff_text_pkg    = generate_diff(old_path, new_path)
        result           = score_diff(name, old_ver, new_ver, eco, diff_text_pkg, old_source_text)

        # Build CVE comparison (old vs new)
        old_cve = cve_map.get((name, old_ver, eco))
        new_cve = cve_map.get((name, new_ver, eco))
        comparison: Optional[CVEComparison] = None
        if old_cve is not None and new_cve is not None:
            comparison = cve_module.compare_cve(old_cve, new_cve)
        elif new_cve is not None:
            comparison = cve_module.compare_cve(
                cve_module.CVEScanResult(name=name, version=old_ver, ecosystem=eco),
                new_cve,
            )
        comparisons[name] = comparison  # type: ignore[assignment]

        # Optional LLM (uses effective level to decide threshold)
        cve_lvl  = comparison.introduced_level if comparison else "INFO"
        eff_lvl  = _max_level(result.level, cve_lvl)
        llm_analysis = None
        if result.score >= llm_module.LLM_SCORE_THRESHOLD:
            llm_analysis = llm_module.analyze_with_llm(
                name=name,
                old_version=old_ver,
                new_version=new_ver,
                ecosystem=eco,
                score=result.score,
                rules=[desc for _, _, desc, _ in result.matched_rules],
                diff_excerpt=result.diff_excerpt,
                backend=llm_backend,
                model=llm_model,
            )

        result.llm_analysis = llm_analysis  # type: ignore[attr-defined]
        results.append(result)
        _print_result(result, llm_analysis, comparison=comparison)

    # ── Step 4: Slack alerts ──────────────────────────────────────────────────
    if slack_webhook:
        send_alerts_for_results(results, slack_webhook)

    elapsed = time.time() - start

    # ── Step 5: Output ────────────────────────────────────────────────────────
    if output_json:
        output = []
        for r in results:
            d = r.to_dict()
            cmp = comparisons.get(r.name)
            if cmp:
                d["cve_introduced"] = [v.to_dict() for v in cmp.introduced]
                d["cve_fixed"]      = [v.to_dict() for v in cmp.fixed]
                d["cve_persistent"] = [v.to_dict() for v in cmp.persistent]
            output.append(d)
        print(json.dumps(output, indent=2))
    else:
        _print_summary(results, comparisons, elapsed, fail_on)

    if any(_effective_should_fail(r, comparisons.get(r.name), fail_on) for r in results):
        return 1
    return 0


# ---------------------------------------------------------------------------
# full-scan — CVE-only mode
# ---------------------------------------------------------------------------

def run_full_scan(
    project_path: str = ".",
    fail_on: str = "high",
    slack_webhook: Optional[str] = None,
    output_json: bool = False,
    min_severity: str = "low",
) -> int:
    """
    Scan ALL dependencies via CVE lookup only (no package download, no diff).

    Single batch HTTP call to OSV.dev — typically < 2 seconds regardless of
    how many packages are listed.

    Returns:
        0  all packages clean (below fail threshold)
        1  one or more packages have CVEs at or above fail threshold
        2  no dependency files found
    """
    start = time.time()
    root  = Path(project_path).resolve()

    print(f"\n{_c('SupplyGuard full-scan', 'BOLD')} (CVE mode) — {_c(str(root), 'CYAN')}\n")

    # ── Step 1: Discover dependencies ────────────────────────────────────────
    deps = discover_and_read(root)
    if not deps:
        print(_c("  No dependency files found.", "GREY"))
        print("  Looked for: requirements.txt, poetry.lock, package.json, package-lock.json")
        print(f"  In: {root}")
        return 2

    valid = [d for d in deps if d.get("version") not in ("unknown", "", None)]
    pypi_count = sum(1 for d in valid if d["ecosystem"] == "pypi")
    npm_count  = sum(1 for d in valid if d["ecosystem"] == "npm")

    print(f"  Found {_c(str(len(valid)), 'BOLD')} packages  "
          f"({pypi_count} PyPI, {npm_count} npm)\n")
    print(_c("  Querying OSV.dev for known vulnerabilities...", "GREY"))

    # ── Step 2: Single batch CVE query ────────────────────────────────────────
    cve_results = cve_module.query_batch(valid)
    elapsed_cve = time.time() - start

    # ── Step 3: Print results ────────────────────────────────────────────────
    min_ord = _LEVEL_ORDER.get(min_severity.upper(), 1)
    vuln_packages: List[CVEScanResult] = []
    blocked: List[CVEScanResult] = []
    fail_ord = _LEVEL_ORDER.get(fail_on.upper(), 3)

    for cve_res in cve_results:
        if not cve_res.has_vulns:
            continue
        highest_ord = _LEVEL_ORDER.get(cve_res.highest_level, 0)
        if highest_ord < min_ord:
            continue
        _print_cve_only(cve_res)
        vuln_packages.append(cve_res)
        if highest_ord >= fail_ord:
            blocked.append(cve_res)

    if not vuln_packages:
        print(f"\n  {_c('All packages clean — no known CVEs found.', 'GREEN', 'BOLD')}")

    elapsed = time.time() - start

    # ── Step 4: Summary ───────────────────────────────────────────────────────
    if output_json:
        print(json.dumps([r.to_dict() for r in cve_results], indent=2))
    else:
        _print_full_scan_summary(cve_results, len(valid), elapsed, fail_on)

    if slack_webhook and blocked:
        _send_cve_slack_alerts(blocked, slack_webhook)

    return 1 if blocked else 0


def _print_full_scan_summary(
    cve_results: List[CVEScanResult],
    total: int,
    elapsed: float,
    fail_on: str,
) -> None:
    counts: Dict[str, int] = {}
    for r in cve_results:
        lvl = r.highest_level if r.has_vulns else "CLEAN"
        counts[lvl] = counts.get(lvl, 0) + 1

    fail_ord = _LEVEL_ORDER.get(fail_on.upper(), 3)
    blocked_count = sum(
        1 for r in cve_results
        if r.has_vulns and _LEVEL_ORDER.get(r.highest_level, 0) >= fail_ord
    )

    print("\n" + "─" * 60)
    print(_c("  FULL SCAN SUMMARY  (CVE mode)", "BOLD"))
    print("─" * 60)
    print(f"  Total packages   : {total}")
    print(f"  With CVEs        : {sum(1 for r in cve_results if r.has_vulns)}")
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if level in counts:
            sty = LEVEL_STYLE.get(level, ())
            print(f"  {level:8}         : {_c(str(counts[level]), *sty)}")
    clean = counts.get("CLEAN", 0)
    if clean:
        print(f"  Clean            : {_c(str(clean), 'GREEN')}")
    print(f"  Elapsed          : {elapsed:.1f}s  (single HTTP batch)")
    print(f"  Fail threshold   : {fail_on.upper()}")
    if blocked_count:
        print(_c(f"\n  ACTION: BLOCKED ({blocked_count} package(s) have CVEs at or above threshold)", "RED", "BOLD"))
        print(_c("  Upgrade affected packages to patched versions.", "YELLOW"))
    else:
        print(_c("\n  ACTION: PASS", "GREEN", "BOLD"))
    print("─" * 60)


def _send_cve_slack_alerts(blocked: List[CVEScanResult], webhook: str) -> None:
    """Minimal Slack alert for full-scan CVE findings."""
    try:
        import urllib.request as _req
        for r in blocked:
            text = (
                f":warning: *SupplyGuard CVE Alert*\n"
                f"Package `{r.name}@{r.version}` ({r.ecosystem}) has "
                f"{len(r.vulns)} known CVE(s) — highest: *{r.highest_level}*"
            )
            payload = json.dumps({"text": text}).encode()
            req = _req.Request(webhook, data=payload, headers={"Content-Type": "application/json"})
            with _req.urlopen(req, timeout=10):
                pass
    except Exception as exc:
        logger.warning("Slack alert failed: %s", exc)


# ---------------------------------------------------------------------------
# diff-only — manual single-package inspection
# ---------------------------------------------------------------------------

def run_diff_only(name: str, old_ver: str, new_ver: str, ecosystem: str) -> int:
    """Fetch, diff, and score a single package version pair (+ CVE status)."""
    start = time.time()

    # Launch CVE query and fetch in parallel
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        cve_future = ex.submit(
            cve_module.query_batch,
            [
                {"name": name, "version": old_ver, "ecosystem": ecosystem},
                {"name": name, "version": new_ver, "ecosystem": ecosystem},
            ],
        )
        old_future = ex.submit(fetch_package, name, old_ver, ecosystem)
        new_future = ex.submit(fetch_package, name, new_ver, ecosystem)

        old_path = old_future.result()
        new_path = new_future.result()
        cve_list = cve_future.result()

    diff_text = generate_diff(old_path, new_path)
    old_source = read_source_text(old_path)
    result = score_diff(name, old_ver, new_ver, ecosystem, diff_text, old_source)

    comparison = None
    if len(cve_list) == 2:
        comparison = cve_module.compare_cve(cve_list[0], cve_list[1])

    _print_result(result, comparison=comparison)
    elapsed = time.time() - start
    print(f"\n  Elapsed: {elapsed:.1f}s")
    return 0


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="supply-guard",
        description="Detect malicious dependency updates in CI/CD pipelines.",
    )
    parser.add_argument("--version", action="version", version="supply-guard 0.1.0")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    parser.add_argument("--config", metavar="FILE", help="Path to config.yaml")

    sub = parser.add_subparsers(dest="command", required=True)

    # ── scan / ci ─────────────────────────────────────────────────────────────
    for cmd_name in ("scan", "ci"):
        cmd = sub.add_parser(cmd_name, help="Scan dependency changes in a PR/branch")
        cmd.add_argument("--base", default=None, metavar="BRANCH",
                         help="Base branch to compare against (default: main)")
        cmd.add_argument("--fail-on", default=None,
                         choices=["medium", "high", "critical"], metavar="LEVEL",
                         help="Minimum risk level to fail CI (default: high)")
        cmd.add_argument("--slack-webhook", default=None, metavar="URL")
        cmd.add_argument("--llm-backend", default=None,
                         choices=["openai", "anthropic", "ollama", "none"])
        cmd.add_argument("--llm-model", default=None, metavar="MODEL")
        cmd.add_argument("--json", dest="output_json", action="store_true",
                         help="Output results as JSON")
        cmd.add_argument("--workers", type=int, default=6, metavar="N",
                         help="Parallel download workers (default: 6)")

    # ── full-scan ─────────────────────────────────────────────────────────────
    fs = sub.add_parser(
        "full-scan",
        help="CVE audit of all dependencies (no git, no downloads, < 2s)",
        description=(
            "Reads dependency files and checks every listed package against OSV.dev "
            "in a single batch HTTP call. No package downloading, no heuristic noise."
        ),
    )
    fs.add_argument("--path", default=".", metavar="DIR",
                    help="Project directory to scan (default: current directory)")
    fs.add_argument("--fail-on", default=None,
                    choices=["medium", "high", "critical"], metavar="LEVEL",
                    help="Minimum CVE severity to fail (default: high)")
    fs.add_argument("--min-severity", default="low",
                    choices=["low", "medium", "high", "critical"], metavar="LEVEL",
                    help="Only show CVEs at or above this severity (default: low)")
    fs.add_argument("--slack-webhook", default=None, metavar="URL")
    fs.add_argument("--json", dest="output_json", action="store_true",
                    help="Output results as JSON")

    # ── diff-only ─────────────────────────────────────────────────────────────
    diff_cmd = sub.add_parser("diff-only", help="Inspect a single package version pair")
    diff_cmd.add_argument("name")
    diff_cmd.add_argument("old_version")
    diff_cmd.add_argument("new_version")
    diff_cmd.add_argument("ecosystem", choices=["pypi", "npm"])

    return parser


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    if sys.platform == "win32":
        import io
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

    parser = _build_parser()
    args   = parser.parse_args()
    _setup_logging(args.verbose)
    config = _load_config(getattr(args, "config", None))

    if args.command == "diff-only":
        sys.exit(run_diff_only(args.name, args.old_version, args.new_version, args.ecosystem))

    fail_on = args.fail_on or config.get("fail_on", "high")
    slack_webhook = (
        getattr(args, "slack_webhook", None)
        or os.environ.get("SUPPLY_GUARD_SLACK_WEBHOOK")
        or config.get("slack_webhook")
    )

    if args.command == "full-scan":
        sys.exit(run_full_scan(
            project_path  = args.path,
            fail_on       = fail_on,
            slack_webhook = slack_webhook,
            output_json   = args.output_json,
            min_severity  = args.min_severity,
        ))

    # scan / ci
    llm_backend = (
        getattr(args, "llm_backend", None)
        or os.environ.get("SUPPLY_GUARD_LLM_BACKEND")
        or config.get("llm", {}).get("backend")
    )
    llm_model = getattr(args, "llm_model", None) or config.get("llm", {}).get("model")
    base_branch = getattr(args, "base", None) or config.get("base_branch", "main")

    sys.exit(run_scan(
        base_branch   = base_branch,
        fail_on       = fail_on,
        slack_webhook = slack_webhook,
        llm_backend   = llm_backend,
        llm_model     = llm_model,
        output_json   = args.output_json,
        max_workers   = args.workers,
    ))


if __name__ == "__main__":
    main()
