"""
Tests for the CVE lookup engine (cve.py).

All tests mock _osv_batch_request so no real network calls are made.
"""

import json
import time
import pytest
from unittest.mock import patch, MagicMock
from pathlib import Path

from supply_guard.core.cve import (
    CVEInfo,
    CVEScanResult,
    CVEComparison,
    query_batch,
    query_single,
    compare_cve,
    _cvss_to_level,
    _parse_cvss_score,
    _parse_fixed_in,
    _parse_osv_vuln,
    _read_cache,
    _write_cache,
    _cache_path,
)

# ---------------------------------------------------------------------------
# Fixtures — sample OSV response fragments
# ---------------------------------------------------------------------------

LODASH_VULN = {
    "id": "GHSA-p6mc-m468-83gw",
    "summary": "Prototype Pollution in lodash",
    "severity": [
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"}
    ],
    "database_specific": {
        "severity": "HIGH",
        "cvss": {"score": 7.5, "type": "CVSS_V3"},
    },
    "affected": [
        {
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "4.17.21"},
                    ],
                }
            ],
        }
    ],
}

REQUESTS_VULN = {
    "id": "CVE-2023-32681",
    "summary": "Requests forwards proxy-authorization header to destination servers",
    "database_specific": {
        "severity": "MODERATE",
        "cvss": {"score": 6.1, "type": "CVSS_V3"},
    },
    "affected": [
        {
            "package": {"name": "requests", "ecosystem": "PyPI"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "2.1.0"},
                        {"fixed": "2.31.0"},
                    ],
                }
            ],
        }
    ],
}

CRITICAL_VULN = {
    "id": "CVE-2021-44228",
    "summary": "Remote code execution in log4j",
    "database_specific": {
        "severity": "CRITICAL",
        "cvss": {"score": 10.0, "type": "CVSS_V3"},
    },
    "affected": [],
}


# ---------------------------------------------------------------------------
# _cvss_to_level
# ---------------------------------------------------------------------------

class TestCvssToLevel:

    def test_critical(self):
        assert _cvss_to_level(9.0) == "CRITICAL"
        assert _cvss_to_level(10.0) == "CRITICAL"

    def test_high(self):
        assert _cvss_to_level(7.0) == "HIGH"
        assert _cvss_to_level(8.9) == "HIGH"

    def test_medium(self):
        assert _cvss_to_level(4.0) == "MEDIUM"
        assert _cvss_to_level(6.9) == "MEDIUM"

    def test_low(self):
        assert _cvss_to_level(0.1) == "LOW"
        assert _cvss_to_level(3.9) == "LOW"

    def test_info_for_zero(self):
        assert _cvss_to_level(0.0) == "INFO"


# ---------------------------------------------------------------------------
# _parse_cvss_score
# ---------------------------------------------------------------------------

class TestParseCvssScore:

    def test_reads_database_specific_cvss_score(self):
        # LODASH_VULN has severity="HIGH" which takes priority → 8.0
        # To test the numeric cvss.score fallback, use a vuln without severity string
        vuln = {
            "database_specific": {
                "cvss": {"score": 7.2, "type": "CVSS_V3"},
                # no "severity" string → numeric path is used
            }
        }
        score = _parse_cvss_score(vuln)
        assert score == 7.2

    def test_reads_severity_enum_fallback(self):
        vuln = {
            "id": "TEST-001",
            "database_specific": {"severity": "HIGH"},
        }
        score = _parse_cvss_score(vuln)
        assert score == 8.0

    def test_moderate_maps_to_6_5(self):
        vuln = {"database_specific": {"severity": "MODERATE"}}
        assert _parse_cvss_score(vuln) == 6.5

    def test_critical_enum(self):
        vuln = {"database_specific": {"severity": "CRITICAL"}}
        assert _parse_cvss_score(vuln) == 9.5

    def test_no_score_returns_zero(self):
        assert _parse_cvss_score({}) == 0.0

    def test_affected_cvss_v3_fallback(self):
        vuln = {
            "affected": [
                {"database_specific": {"cvss_v3": {"base_score": 8.8}}}
            ]
        }
        assert _parse_cvss_score(vuln) == 8.8


# ---------------------------------------------------------------------------
# _parse_fixed_in
# ---------------------------------------------------------------------------

class TestParseFixedIn:

    def test_extracts_fixed_version_npm(self):
        fixed = _parse_fixed_in(LODASH_VULN, "npm", "lodash")
        assert fixed == "4.17.21"

    def test_extracts_fixed_version_pypi(self):
        fixed = _parse_fixed_in(REQUESTS_VULN, "PyPI", "requests")
        assert fixed == "2.31.0"

    def test_returns_none_for_wrong_package(self):
        fixed = _parse_fixed_in(LODASH_VULN, "npm", "other-pkg")
        assert fixed is None

    def test_returns_none_when_no_affected(self):
        assert _parse_fixed_in({}, "npm", "pkg") is None


# ---------------------------------------------------------------------------
# query_batch — mocked HTTP
# ---------------------------------------------------------------------------

class TestQueryBatch:

    @pytest.fixture(autouse=True)
    def _isolate_cache(self, monkeypatch, tmp_path):
        """Redirect CVE cache to a temp dir so disk state never leaks between tests."""
        monkeypatch.setattr("supply_guard.core.cve.CVE_CACHE_DIR", tmp_path)

    def test_returns_cve_for_vulnerable_package(self):
        with patch("supply_guard.core.cve._osv_batch_request",
                   return_value=[{"vulns": [LODASH_VULN]}]):
            results = query_batch([{"name": "lodash", "version": "4.17.20", "ecosystem": "npm"}])

        assert len(results) == 1
        r = results[0]
        assert r.name == "lodash"
        assert r.has_vulns
        assert r.vulns[0].id == "GHSA-p6mc-m468-83gw"
        assert r.vulns[0].severity == "HIGH"
        assert r.vulns[0].fixed_in == "4.17.21"

    def test_returns_clean_for_safe_package(self):
        with patch("supply_guard.core.cve._osv_batch_request",
                   return_value=[{"vulns": []}]):
            results = query_batch([{"name": "lodash", "version": "4.17.21", "ecosystem": "npm"}])

        assert len(results) == 1
        assert not results[0].has_vulns
        assert results[0].highest_level == "INFO"

    def test_batch_preserves_order(self):
        with patch("supply_guard.core.cve._osv_batch_request",
                   return_value=[{"vulns": [LODASH_VULN]}, {"vulns": [REQUESTS_VULN]}]):
            results = query_batch([
                {"name": "lodash",    "version": "4.17.20", "ecosystem": "npm"},
                {"name": "requests",  "version": "2.28.0",  "ecosystem": "pypi"},
            ])

        assert results[0].name == "lodash"
        assert results[1].name == "requests"
        assert results[1].vulns[0].id == "CVE-2023-32681"

    def test_empty_input_returns_empty(self):
        with patch("supply_guard.core.cve._osv_batch_request", return_value=[]) as mock:
            results = query_batch([])
        mock.assert_not_called()
        assert results == []

    def test_network_failure_returns_empty_vulns(self):
        with patch("supply_guard.core.cve._osv_batch_request", return_value=[{}]):
            results = query_batch([{"name": "pkg", "version": "1.0.0", "ecosystem": "npm"}])
        assert results[0].has_vulns is False

    def test_highest_level_critical(self):
        with patch("supply_guard.core.cve._osv_batch_request",
                   return_value=[{"vulns": [CRITICAL_VULN]}]):
            results = query_batch([{"name": "log4j", "version": "2.14.0", "ecosystem": "npm"}])
        assert results[0].highest_level == "CRITICAL"


# ---------------------------------------------------------------------------
# query_single
# ---------------------------------------------------------------------------

def test_query_single_wraps_batch():
    with patch("supply_guard.core.cve._osv_batch_request",
               return_value=[{"vulns": [LODASH_VULN]}]):
        result = query_single("lodash", "4.17.20", "npm")

    assert isinstance(result, CVEScanResult)
    assert result.has_vulns


# ---------------------------------------------------------------------------
# Cache behaviour
# ---------------------------------------------------------------------------

class TestCache:

    def test_cache_write_and_read(self, tmp_path, monkeypatch):
        monkeypatch.setattr("supply_guard.core.cve.CVE_CACHE_DIR", tmp_path)
        vulns = [CVEInfo(id="GHSA-xxx", summary="test", severity="HIGH",
                         cvss_score=7.5, fixed_in="1.1.0")]
        _write_cache("testpkg", "1.0.0", "npm", vulns)
        loaded = _read_cache("testpkg", "1.0.0", "npm")
        assert loaded is not None
        assert len(loaded) == 1
        assert loaded[0].id == "GHSA-xxx"
        assert loaded[0].fixed_in == "1.1.0"

    def test_cache_hit_skips_http(self, tmp_path, monkeypatch):
        monkeypatch.setattr("supply_guard.core.cve.CVE_CACHE_DIR", tmp_path)
        vulns = [CVEInfo(id="CVE-001", summary="cached", severity="LOW",
                         cvss_score=2.0, fixed_in=None)]
        _write_cache("cached-pkg", "2.0.0", "npm", vulns)

        with patch("supply_guard.core.cve._osv_batch_request") as mock_http:
            results = query_batch([{"name": "cached-pkg", "version": "2.0.0", "ecosystem": "npm"}])
        mock_http.assert_not_called()
        assert results[0].from_cache is True
        assert results[0].vulns[0].id == "CVE-001"

    def test_expired_cache_refetches(self, tmp_path, monkeypatch):
        monkeypatch.setattr("supply_guard.core.cve.CVE_CACHE_DIR", tmp_path)
        path = _cache_path("old-pkg", "1.0.0", "npm")
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write cache with very old timestamp
        path.write_text(json.dumps({"fetched_at": 1, "vulns": []}), encoding="utf-8")

        with patch("supply_guard.core.cve._osv_batch_request",
                   return_value=[{"vulns": [LODASH_VULN]}]) as mock_http:
            results = query_batch([{"name": "old-pkg", "version": "1.0.0", "ecosystem": "npm"}])
        mock_http.assert_called_once()
        assert results[0].has_vulns

    def test_mixed_cache_and_live(self, tmp_path, monkeypatch):
        monkeypatch.setattr("supply_guard.core.cve.CVE_CACHE_DIR", tmp_path)
        # Pre-cache first package
        cached_vuln = CVEInfo(id="CACHED-001", summary="cached", severity="LOW",
                              cvss_score=2.0, fixed_in=None)
        _write_cache("cached-pkg", "1.0.0", "npm", [cached_vuln])

        with patch("supply_guard.core.cve._osv_batch_request",
                   return_value=[{"vulns": [LODASH_VULN]}]) as mock_http:
            results = query_batch([
                {"name": "cached-pkg", "version": "1.0.0", "ecosystem": "npm"},
                {"name": "live-pkg",   "version": "2.0.0", "ecosystem": "npm"},
            ])

        # HTTP called only for the uncached package
        assert mock_http.call_count == 1
        call_queries = mock_http.call_args[0][0]
        assert len(call_queries) == 1
        assert call_queries[0]["package"]["name"] == "live-pkg"

        # Results still in original order
        assert results[0].name == "cached-pkg"
        assert results[1].name == "live-pkg"


# ---------------------------------------------------------------------------
# compare_cve
# ---------------------------------------------------------------------------

class TestCompareCve:

    def _make_result(self, name, version, vulns):
        return CVEScanResult(name=name, version=version, ecosystem="npm", vulns=vulns)

    def _vuln(self, vid, sev="HIGH", score=7.5):
        return CVEInfo(id=vid, summary="test", severity=sev, cvss_score=score)

    def test_introduced_cve_detected(self):
        old = self._make_result("pkg", "1.0.0", [])
        new = self._make_result("pkg", "1.0.1", [self._vuln("CVE-NEW-001")])
        cmp = compare_cve(old, new)
        assert len(cmp.introduced) == 1
        assert cmp.introduced[0].id == "CVE-NEW-001"
        assert cmp.fixed == []
        assert cmp.persistent == []

    def test_fixed_cve_detected(self):
        v = self._vuln("CVE-OLD-001")
        old = self._make_result("pkg", "1.0.0", [v])
        new = self._make_result("pkg", "1.0.1", [])
        cmp = compare_cve(old, new)
        assert len(cmp.fixed) == 1
        assert cmp.fixed[0].id == "CVE-OLD-001"
        assert cmp.introduced == []

    def test_persistent_cve_detected(self):
        v = self._vuln("CVE-PERSIST-001")
        old = self._make_result("pkg", "1.0.0", [v])
        new = self._make_result("pkg", "1.0.1", [v])
        cmp = compare_cve(old, new)
        assert len(cmp.persistent) == 1
        assert cmp.introduced == []
        assert cmp.fixed == []

    def test_mixed_scenario(self):
        old_v   = self._vuln("CVE-OLD-001")
        shared  = self._vuln("CVE-SHARED-001")
        new_v   = self._vuln("CVE-NEW-001")
        old = self._make_result("pkg", "1.0.0", [old_v, shared])
        new = self._make_result("pkg", "1.0.1", [shared, new_v])
        cmp = compare_cve(old, new)
        assert {v.id for v in cmp.introduced}  == {"CVE-NEW-001"}
        assert {v.id for v in cmp.fixed}       == {"CVE-OLD-001"}
        assert {v.id for v in cmp.persistent}  == {"CVE-SHARED-001"}

    def test_introduced_level_reflects_highest(self):
        v_high = self._vuln("CVE-A", sev="HIGH", score=8.0)
        v_crit = self._vuln("CVE-B", sev="CRITICAL", score=9.5)
        old = self._make_result("pkg", "1.0.0", [])
        new = self._make_result("pkg", "1.0.1", [v_high, v_crit])
        cmp = compare_cve(old, new)
        assert cmp.introduced_level == "CRITICAL"

    def test_clean_bump_no_changes(self):
        old = self._make_result("pkg", "1.0.0", [])
        new = self._make_result("pkg", "1.0.1", [])
        cmp = compare_cve(old, new)
        assert not cmp.has_any
        assert cmp.introduced_level == "INFO"


# ---------------------------------------------------------------------------
# CVEScanResult properties
# ---------------------------------------------------------------------------

class TestCVEScanResultProperties:

    def test_has_vulns_false_when_empty(self):
        r = CVEScanResult(name="pkg", version="1.0.0", ecosystem="npm")
        assert r.has_vulns is False
        assert r.highest_level == "INFO"

    def test_vuln_ids_set(self):
        v1 = CVEInfo(id="A", summary="", severity="HIGH", cvss_score=8.0)
        v2 = CVEInfo(id="B", summary="", severity="LOW",  cvss_score=2.0)
        r  = CVEScanResult(name="pkg", version="1.0.0", ecosystem="npm", vulns=[v1, v2])
        assert r.vuln_ids == {"A", "B"}

    def test_to_dict_structure(self):
        v = CVEInfo(id="CVE-001", summary="test", severity="HIGH",
                    cvss_score=7.5, fixed_in="1.1.0")
        r = CVEScanResult(name="pkg", version="1.0.0", ecosystem="npm", vulns=[v])
        d = r.to_dict()
        assert d["name"] == "pkg"
        assert d["highest_level"] == "HIGH"
        assert len(d["vulns"]) == 1
        assert d["vulns"][0]["id"] == "CVE-001"
        assert d["vulns"][0]["fixed_in"] == "1.1.0"
