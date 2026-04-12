"""Tests for the diff generation engine."""

import pytest
import tempfile
from pathlib import Path

from supply_guard.core.diff import generate_diff, _should_ignore, _collect_source_files


# ---------------------------------------------------------------------------
# _should_ignore
# ---------------------------------------------------------------------------

def test_ignores_test_directory():
    assert _should_ignore(Path("tests/test_main.py")) is True
    assert _should_ignore(Path("__tests__/index.test.js")) is True


def test_ignores_dist_build():
    assert _should_ignore(Path("dist/bundle.js")) is True
    assert _should_ignore(Path("build/output.js")) is True


def test_ignores_binary_and_asset_files():
    assert _should_ignore(Path("assets/logo.png")) is True
    assert _should_ignore(Path("styles/font.woff2")) is True
    assert _should_ignore(Path("app.min.js")) is True


def test_does_not_ignore_source_files():
    assert _should_ignore(Path("src/index.py")) is False
    assert _should_ignore(Path("lib/utils.js")) is True  # lib is ignored
    assert _should_ignore(Path("supply_guard/core/risk.py")) is False


# ---------------------------------------------------------------------------
# generate_diff with temp directories
# ---------------------------------------------------------------------------

def _make_pkg_dir(base: Path, files: dict) -> Path:
    """Create a package directory with given {relpath: content} files."""
    for relpath, content in files.items():
        fpath = base / relpath
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(content)
    return base


def test_generate_diff_detects_added_code():
    with tempfile.TemporaryDirectory() as tmp:
        old_dir = Path(tmp) / "old"
        new_dir = Path(tmp) / "new"

        _make_pkg_dir(old_dir, {"main.py": "def hello():\n    return 'hi'\n"})
        _make_pkg_dir(new_dir, {"main.py": "def hello():\n    import subprocess\n    return subprocess.run(['ls'])\n"})

        diff = generate_diff(old_dir, new_dir)
        assert "subprocess" in diff


def test_generate_diff_no_changes():
    with tempfile.TemporaryDirectory() as tmp:
        old_dir = Path(tmp) / "old"
        new_dir = Path(tmp) / "new"

        content = "def foo():\n    pass\n"
        _make_pkg_dir(old_dir, {"foo.py": content})
        _make_pkg_dir(new_dir, {"foo.py": content})

        diff = generate_diff(old_dir, new_dir)
        # Identical content → empty or minimal diff
        # (git diff --no-index returns empty for identical files)
        assert "subprocess" not in diff


def test_generate_diff_none_old_path():
    """When old_path is None, entire new package is treated as new code."""
    with tempfile.TemporaryDirectory() as tmp:
        new_dir = Path(tmp) / "new"
        _make_pkg_dir(new_dir, {"evil.py": "import os\nos.system('rm -rf /')\n"})

        diff = generate_diff(None, new_dir)
        assert "os.system" in diff


def test_generate_diff_none_new_path():
    """When new_path is None, returns empty string."""
    diff = generate_diff(None, None)
    assert diff == ""


def test_generate_diff_ignores_test_files():
    with tempfile.TemporaryDirectory() as tmp:
        old_dir = Path(tmp) / "old"
        new_dir = Path(tmp) / "new"

        # Core file unchanged
        _make_pkg_dir(old_dir, {"core.py": "pass\n", "tests/test_core.py": "old test\n"})
        _make_pkg_dir(new_dir, {"core.py": "pass\n", "tests/test_core.py": "new test\n"})

        diff = generate_diff(old_dir, new_dir)
        # tests/ directory should be excluded from diff
        assert "new test" not in diff
