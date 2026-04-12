"""Tests for the dependency change detector."""

import pytest
from supply_guard.core.detector import (
    detect_changes,
    _parse_requirements_txt,
    _parse_poetry_lock,
    _parse_package_json,
    _parse_package_lock_json,
)

# ---------------------------------------------------------------------------
# requirements.txt
# ---------------------------------------------------------------------------

REQUIREMENTS_DIFF = """\
diff --git a/requirements.txt b/requirements.txt
index abc123..def456 100644
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,4 +1,4 @@
 flask==2.3.0
-requests==2.31.0
+requests==2.32.0
 numpy==1.26.0
-boto3==1.28.0
+boto3==1.29.0
"""


def test_requirements_txt_detects_changes():
    changes = _parse_requirements_txt(REQUIREMENTS_DIFF)
    assert len(changes) == 2

    names = {c["name"] for c in changes}
    assert "requests" in names
    assert "boto3" in names

    req = next(c for c in changes if c["name"] == "requests")
    assert req["old"] == "2.31.0"
    assert req["new"] == "2.32.0"
    assert req["ecosystem"] == "pypi"


def test_requirements_txt_unchanged_not_reported():
    diff = """\
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1 +1 @@
-flask==2.3.0
+flask==2.3.0
"""
    changes = _parse_requirements_txt(diff)
    assert changes == []


# ---------------------------------------------------------------------------
# poetry.lock
# ---------------------------------------------------------------------------

POETRY_DIFF = """\
diff --git a/poetry.lock b/poetry.lock
--- a/poetry.lock
+++ b/poetry.lock
@@ -10,7 +10,7 @@
 [[package]]
-name = "cryptography"
-version = "41.0.0"
+name = "cryptography"
+version = "42.0.0"
"""


def test_poetry_lock_detects_changes():
    changes = _parse_poetry_lock(POETRY_DIFF)
    assert len(changes) == 1
    assert changes[0]["name"] == "cryptography"
    assert changes[0]["old"] == "41.0.0"
    assert changes[0]["new"] == "42.0.0"
    assert changes[0]["ecosystem"] == "pypi"


# ---------------------------------------------------------------------------
# package.json
# ---------------------------------------------------------------------------

PACKAGE_JSON_DIFF = """\
diff --git a/package.json b/package.json
--- a/package.json
+++ b/package.json
@@ -5,7 +5,7 @@
   "dependencies": {
-    "lodash": "^4.17.20",
+    "lodash": "^4.17.21",
-    "axios": "^1.4.0",
+    "axios": "^1.5.0"
   }
"""


def test_package_json_detects_changes():
    changes = _parse_package_json(PACKAGE_JSON_DIFF)
    names = {c["name"] for c in changes}
    assert "lodash" in names
    assert "axios" in names

    lodash = next(c for c in changes if c["name"] == "lodash")
    # Versions are normalized (^ prefix stripped) so the fetcher can look them up
    assert lodash["old"] == "4.17.20"
    assert lodash["new"] == "4.17.21"
    assert lodash["ecosystem"] == "npm"


# ---------------------------------------------------------------------------
# Full pipeline with detect_changes
# ---------------------------------------------------------------------------

FULL_DIFF = """\
diff --git a/requirements.txt b/requirements.txt
index abc..def 100644
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,2 +1,2 @@
-requests==2.31.0
+requests==2.32.0
diff --git a/package.json b/package.json
index ghi..jkl 100644
--- a/package.json
+++ b/package.json
@@ -3,3 +3,3 @@
-    "lodash": "^4.17.20",
+    "lodash": "^4.17.21",
"""


def test_detect_changes_full():
    changes = detect_changes(diff_text=FULL_DIFF)
    assert len(changes) == 2
    ecosystems = {c["ecosystem"] for c in changes}
    assert "pypi" in ecosystems
    assert "npm" in ecosystems


def test_detect_changes_empty_diff():
    changes = detect_changes(diff_text="")
    assert changes == []


def test_detect_changes_no_dep_files():
    diff = """\
diff --git a/README.md b/README.md
--- a/README.md
+++ b/README.md
@@ -1 +1 @@
-Hello
+World
"""
    changes = detect_changes(diff_text=diff)
    assert changes == []
