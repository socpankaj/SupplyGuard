# Changelog

All notable changes to SupplyGuard will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0] — 2025-04-12

Initial release.

### Added

**Core engine**
- `detector.py` — git diff parser supporting `requirements.txt`, `poetry.lock`,
  `package.json`, `package-lock.json`; semver range normalisation (`^4.17.20` → `4.17.20`)
- `fetcher.py` — parallel PyPI (`.tar.gz` sdist) and npm (`npm pack`) downloader
  with local disk cache at `~/.supply_guard/cache/`
- `diff.py` — unified diff engine using `git diff --no-index` with Python
  `difflib` fallback; strips `tests/`, `docs/`, `dist/`, `build/`, minified files
- `reader.py` — direct dependency file reader for `full-scan` mode (no git needed)

**CVE layer** (`cve.py`)
- Batch CVE lookup via [OSV.dev](https://osv.dev) — no API key required
- Parallel `/v1/query` calls (ThreadPoolExecutor, max 8 workers)
- 24-hour local cache at `~/.supply_guard/cache/cve/`
- `compare_cve()` — classifies CVEs between old and new version as
  `INTRODUCED`, `FIXED`, or `PERSISTENT`
- CVSS score parsing from `database_specific.severity` string (primary)
  with numeric `cvss.score` and `cvss_v3.base_score` fallbacks

**Behavior-change detection** (`risk.py`)
- Three-pass scoring engine:
  - Pass 1: Novelty filter — skips any pattern already in old version source
  - Pass 2: Context modifiers — zeroes scores for build tools / HTTP clients
    doing expected things; reduces scores for HTTP to trusted domains
  - Pass 3: Combination bonuses — `eval+base64`, `network+env`, `postinstall+http`, etc.
- 15 Python (PyPI) rules across 8 categories
- 15 Node.js (npm) rules across 9 categories
- Confidence score (0–100%) per finding
- Risk levels: LOW (0–2), MEDIUM (3–5), HIGH (6–9), CRITICAL (10+)

**Context knowledge base** (`context.py`)
- `KNOWN_BUILD_TOOLS` — 50+ packages (esbuild, webpack, rollup, tailwindcss,
  @swc/core, typescript, jest, etc.)
- `KNOWN_HTTP_CLIENTS` — axios, requests, node-fetch, httpx, got, etc.
- `TRUSTED_DOMAINS` — GitHub, npmjs.org, PyPI, major CDNs, cloud provider
  artifact stores

**CLI** (`cli.py`)
- `supply-guard scan` — git-diff mode: CVE lookup + diff behavior in parallel
- `supply-guard ci` — same as scan, exits `1` on findings (for CI pipelines)
- `supply-guard full-scan` — CVE-only mode, single batch HTTP call, < 2s
- `supply-guard diff-only` — manual single-package inspection
- `--fail-on medium|high|critical` — configurable CI fail threshold
- `--min-severity` — filter full-scan output by minimum CVE severity
- `--json` — machine-readable JSON output
- `--slack-webhook` — Slack Block Kit alerts for HIGH/CRITICAL
- `--llm-backend openai|anthropic|ollama` — optional LLM second opinion
- YAML config file support (`config.yaml`)
- Windows compatible — UTF-8 stdout, `npm.cmd` detection, quoted path handling

**Integrations**
- Slack webhook alerts (`slack.py`) with Block Kit formatting
- Pluggable LLM backends (`llm.py`) — OpenAI, Anthropic, Ollama

**Tests**
- 83 tests across 4 test files
- All CVE tests run against mocked HTTP (no network calls in `pytest`)
- test_cve.py (35), test_risk.py (32), test_diff.py (9), test_detector.py (7)
