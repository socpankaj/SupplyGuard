"""
context.py - Static context knowledge for reducing false positives.

Contains:
  - KNOWN_BUILD_TOOLS   : packages where shell/fs/env patterns are expected
  - KNOWN_HTTP_CLIENTS  : packages where outbound HTTP is their core purpose
  - TRUSTED_DOMAINS     : registries, CDNs, cloud providers that are low-risk
  - Category helpers    : domain extraction, build-tool detection
"""

import re
from typing import Optional
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Package registries / well-known build tools
# ---------------------------------------------------------------------------

# Packages where child_process / subprocess / fs / process.env are EXPECTED
# because they are compilers, bundlers, linters, or native-addon wrappers.
# These patterns are NOT removed from scoring — they are context-reduced
# (score multiplied by CONTEXT_MULTIPLIER_BUILD_TOOL instead of 1.0).
KNOWN_BUILD_TOOLS = frozenset({
    # JS bundlers / build systems
    "esbuild", "webpack", "webpack-cli", "webpack-dev-server",
    "rollup", "vite", "parcel", "parcel-bundler", "turbopack",
    "rspack", "@rspack/cli", "swcpack",
    # Transpilers
    "@swc/core", "@swc/cli", "swc", "@babel/core", "@babel/cli",
    "babel-cli", "@babel/preset-env", "@babel/preset-typescript",
    # Platform-specific esbuild / swc binaries
    "@esbuild/linux-x64", "@esbuild/linux-arm64",
    "@esbuild/darwin-x64", "@esbuild/darwin-arm64",
    "@esbuild/win32-x64", "@esbuild/win32-arm64",
    "@swc/core-linux-x64-gnu", "@swc/core-linux-x64-musl",
    "@swc/core-darwin-arm64", "@swc/core-darwin-x64",
    "@swc/core-win32-x64-msvc",
    # CSS tooling
    "tailwindcss", "postcss", "postcss-cli",
    "sass", "node-sass", "less", "stylus",
    "autoprefixer", "cssnano", "lightningcss",
    # TypeScript
    "typescript", "ts-node", "tsx", "ts-jest", "tsc-alias",
    # Test runners (note: watch these — they can still behave badly)
    "jest", "vitest", "mocha", "jasmine", "@jest/core",
    "jest-runner", "@vitest/runner",
    # Linters / formatters
    "eslint", "prettier", "tslint", "stylelint",
    "eslint-cli", "@eslint/eslintrc",
    # Native addon build infrastructure
    "node-gyp", "node-pre-gyp", "prebuild", "prebuild-install",
    "bindings", "nan", "node-addon-api", "@mapbox/node-pre-gyp",
    # Build utilities
    "cross-env", "concurrently", "npm-run-all", "nodemon",
    "chokidar-cli", "rimraf", "mkdirp", "shx",
    # Python equivalents
    "setuptools", "wheel", "build", "flit", "hatchling",
    "cython", "cffi", "pybind11",
})

# Packages where outbound HTTP is their entire reason for existing
KNOWN_HTTP_CLIENTS = frozenset({
    "axios", "node-fetch", "got", "superagent", "needle", "request",
    "undici", "cross-fetch", "isomorphic-fetch", "whatwg-fetch",
    "ky", "ofetch", "wretch", "bent",
    # Python
    "requests", "httpx", "aiohttp", "urllib3", "httpcore",
})

# ---------------------------------------------------------------------------
# Trusted domains — presence of these in HTTP calls lowers risk score
# ---------------------------------------------------------------------------

TRUSTED_DOMAINS = frozenset({
    # Package registries
    "registry.npmjs.org", "npmjs.org",
    "pypi.org", "files.pythonhosted.org", "pythonhosted.org",
    # Code hosting
    "github.com", "raw.githubusercontent.com", "api.github.com",
    "objects.githubusercontent.com", "codeload.github.com",
    "gitlab.com", "bitbucket.org",
    # CDNs
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
    "esm.sh", "jspm.dev",
    # Cloud provider artifact stores (used by native addon downloads)
    "s3.amazonaws.com", "amazonaws.com",
    "storage.googleapis.com", "googleapis.com",
    "azure.com", "azureedge.net",
    # Platform / runtime downloads
    "nodejs.org", "electron.github.io", "update.electronjs.org",
    "releases.hashicorp.com", "dl.google.com",
})

# URL pattern to fish out domains from source code
_URL_RE = re.compile(
    r'https?://([a-zA-Z0-9][-a-zA-Z0-9.]*\.[a-zA-Z]{2,})',
    re.IGNORECASE,
)

# Context multipliers applied to base scores
CONTEXT_MULTIPLIER_BUILD_TOOL = 0.0   # expected behavior → no score
CONTEXT_MULTIPLIER_HTTP_CLIENT = 0.0  # HTTP is the whole point → no score


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def is_build_tool(name: str, ecosystem: str) -> bool:
    """Return True if the package is a known build tool / compiler / bundler."""
    # Normalise scoped npm names: @esbuild/linux-x64 → esbuild/linux-x64
    normalized = name.lower().lstrip("@")
    return name.lower() in KNOWN_BUILD_TOOLS or normalized in KNOWN_BUILD_TOOLS


def is_http_client(name: str, ecosystem: str) -> bool:
    """Return True if the package is a known HTTP client library."""
    return name.lower() in KNOWN_HTTP_CLIENTS


def extract_domains(text: str) -> list:
    """Return list of unique domains found in URL strings inside text."""
    return list({m.lower() for m in _URL_RE.findall(text)})


def is_trusted_domain(domain: str) -> bool:
    """
    Return True if a domain is considered trusted (registries, CDNs, cloud).

    Also matches subdomains of trusted root domains.
    e.g. 'foo.amazonaws.com' is trusted because 'amazonaws.com' is trusted.
    """
    domain = domain.lower().strip()
    if domain in TRUSTED_DOMAINS:
        return True
    # Check if domain ends with a trusted root
    for trusted in TRUSTED_DOMAINS:
        if domain.endswith("." + trusted):
            return True
    return False


def all_domains_trusted(text: str) -> bool:
    """
    Return True if every URL in text points to a trusted domain,
    OR if no URLs are present (no network activity detected).
    """
    domains = extract_domains(text)
    if not domains:
        return True  # no URLs found — can't flag
    return all(is_trusted_domain(d) for d in domains)


def has_unknown_domain(text: str) -> bool:
    """Return True if any URL in text points to an untrusted domain."""
    domains = extract_domains(text)
    return any(not is_trusted_domain(d) for d in domains)


def is_binary_download_pattern(text: str) -> bool:
    """
    Return True if the text looks like a standard binary/native-addon download
    pattern (e.g. prebuild-install, node-pre-gyp downloading a .node file).
    These are common in packages with native binaries and are lower risk.
    """
    binary_indicators = [
        r"\.node\b",                    # .node binary file
        r"prebuild",                    # prebuild / prebuild-install
        r"node-pre-gyp",
        r"node-gyp",
        r"\.(tar\.gz|tgz|zip)\b",       # archive download
        r"platform.*arch|arch.*platform", # platform-specific download
    ]
    for pattern in binary_indicators:
        if re.search(pattern, text, re.IGNORECASE):
            return True
    return False
