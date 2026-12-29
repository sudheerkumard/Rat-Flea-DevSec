# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Pluggable advisory sources: adapters, the lookup contract, VEX routing, and end-to-end matching."""
import json

from ratflea_engine import advisories, advisory_sources, verify, vex


def _write(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")


OSV_DOC = {
    "id": "OSV-TEST-1", "modified": "2026-01-01T00:00:00Z", "summary": "RCE in demolib",
    "aliases": ["CVE-2026-00001"],
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    "affected": [{"package": {"ecosystem": "PyPI", "name": "demolib"},
                  "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
}
GHSA_DOC = {
    "ghsa_id": "GHSA-xxxx-yyyy-zzzz", "cve_id": "CVE-2026-00002", "severity": "high",
    "summary": "Prototype pollution in widget",
    "vulnerabilities": [{"package": {"ecosystem": "npm", "name": "widget"},
                         "vulnerable_version_range": "< 1.5.0", "first_patched_version": {"identifier": "1.5.0"}}],
}
NVD_FEED = {"vulnerabilities": [{"cve": {
    "id": "CVE-2026-00001", "vulnStatus": "Analyzed", "lastModified": "2026-02-01T00:00:00",
    "descriptions": [{"lang": "en", "value": "NVD enrichment"}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}}]}
OPENVEX_DOC = {
    "@context": "https://openvex.dev/ns/v0.2.0", "@id": "vex-1", "author": "sec",
    "statements": [{"vulnerability": {"name": "CVE-2026-00001"},
                    "products": [{"@id": "pkg:pypi/demolib@1.0.0"}],
                    "status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"}],
}


def _demolib():
    return [{"ecosystem": "pypi", "name": "demolib", "version": "1.0.0", "file": "requirements.txt",
             "purl": "pkg:pypi/demolib@1.0.0"}]


def test_file_source_osv_matches(tmp_path):
    _write(tmp_path / "osv1.json", OSV_DOC)
    lookup, vex_docs = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    assert callable(lookup) and vex_docs == []
    pairs = advisories.evaluate(_demolib(), lookup, [])
    assert len(pairs) == 1
    _, v = pairs[0]
    assert v["cve"] == "CVE-2026-00001" and v["severity"] == "critical" and v["fixed"] == "2.0.0"


def test_ghsa_range_match(tmp_path):
    _write(tmp_path / "ghsa.json", GHSA_DOC)
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    comps = [{"ecosystem": "npm", "name": "widget", "version": "1.0.0", "file": "package.json",
              "purl": "pkg:npm/widget@1.0.0"}]
    pairs = advisories.evaluate(comps, lookup, [])
    assert [(v["cve"], v["fixed"]) for _, v in pairs] == [("CVE-2026-00002", "1.5.0")]
    # A fixed version is not matched.
    comps[0]["version"] = "1.5.0"
    assert advisories.evaluate(comps, lookup, []) == []


def test_nvd_feed_unwrapped_and_enriches_by_cve(tmp_path):
    _write(tmp_path / "nvd.json", NVD_FEED)
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "nvd", "path": str(tmp_path)}]})
    recs = lookup([], ["CVE-2026-00001"])
    assert len(recs) == 1
    norm = recs[0]["payload"]["normalized"]
    assert norm["source"] == "NVD" and norm["cvss"] == 9.8


def test_vex_doc_auto_routed_and_suppresses(tmp_path):
    # A mixed directory: the advisory creates the finding, the OpenVEX doc disposes of it.
    _write(tmp_path / "osv1.json", OSV_DOC)
    _write(tmp_path / "vex1.json", OPENVEX_DOC)
    lookup, vex_docs = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    assert len(vex_docs) == 1                       # VEX auto-routed out of the advisory records
    pairs = advisories.evaluate(_demolib(), lookup, [])
    assert len(pairs) == 1
    findings = [{"engine": "sca", "cve": "CVE-2026-00001", "rule_id": "CVE-2026-00001",
                 "purl": "pkg:pypi/demolib@1.0.0", "package": "demolib", "version": "1.0.0"}]
    summary = vex.apply(findings, vex_docs)
    assert summary["applied"] == 1 and summary["not_affected"] == 1


def test_rest_source_list_mode(monkeypatch):
    monkeypatch.setattr(advisory_sources.vulndb, "offline", lambda: False)
    monkeypatch.setattr(advisory_sources.vulndb, "_http_json", lambda url, *a, **k: {"advisories": [OSV_DOC]})
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "rest", "url": "https://vulndb.internal/api"}]})
    pairs = advisories.evaluate(_demolib(), lookup, [])
    assert [v["cve"] for _, v in pairs] == ["CVE-2026-00001"]


def test_rest_source_offline_is_skipped(monkeypatch):
    monkeypatch.setattr(advisory_sources.vulndb, "offline", lambda: True)
    called = []
    monkeypatch.setattr(advisory_sources.vulndb, "_http_json", lambda *a, **k: called.append(1) or {})
    lookup, vex_docs = advisory_sources.build_lookup({"sources": [{"type": "rest", "url": "https://x/api"}]})
    assert lookup is None and vex_docs == [] and not called      # never dialed the network offline


def test_unconfigured_returns_none(monkeypatch):
    for var in ("RATFLEA_ADVISORY_SOURCES", "RATFLEA_ADVISORY_DIR", "RATFLEA_ADVISORY_REST", "RATFLEA_VEX_DIR"):
        monkeypatch.delenv(var, raising=False)
    assert advisory_sources.from_env() == (None, [])


def test_malformed_doc_skipped_not_raised(tmp_path):
    (tmp_path / "broken.json").write_text("{ this is not json", encoding="utf-8")
    _write(tmp_path / "good.json", OSV_DOC)
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    pairs = advisories.evaluate(_demolib(), lookup, [])      # the good advisory still loads
    assert [v["cve"] for _, v in pairs] == ["CVE-2026-00001"]


def test_non_redhat_csaf_advisory_is_skipped_not_fatal(tmp_path):
    # A CSAF security advisory from another publisher is unsupported for creation; it must skip, not crash.
    _write(tmp_path / "csaf.json", {"document": {"publisher": {"namespace": "https://example.com"},
                                                 "tracking": {"id": "EX-1"}}, "vulnerabilities": []})
    _write(tmp_path / "good.json", OSV_DOC)
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    assert [v["cve"] for _, v in advisories.evaluate(_demolib(), lookup, [])] == ["CVE-2026-00001"]


def test_from_env_dir_shorthand(tmp_path, monkeypatch):
    _write(tmp_path / "osv1.json", OSV_DOC)
    monkeypatch.setenv("RATFLEA_ADVISORY_SOURCES", str(tmp_path))
    monkeypatch.delenv("RATFLEA_VEX_DIR", raising=False)
    lookup, _ = advisory_sources.from_env()
    assert [v["cve"] for _, v in advisories.evaluate(_demolib(), lookup, [])] == ["CVE-2026-00001"]


def test_combine_merges_and_short_circuits(tmp_path):
    _write(tmp_path / "osv1.json", OSV_DOC)
    env_lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    assert advisory_sources.combine(None, None) is None
    assert advisory_sources.combine(env_lookup) is env_lookup          # single live lookup passes through
    merged = advisory_sources.combine(lambda k, c: [], env_lookup)     # empty store + env file source
    pairs = advisories.evaluate(_demolib(), merged, [])
    assert [v["cve"] for _, v in pairs] == ["CVE-2026-00001"]


def test_for_backend_combines_store_and_env(tmp_path, monkeypatch):
    _write(tmp_path / "osv1.json", OSV_DOC)
    monkeypatch.setenv("RATFLEA_ADVISORY_SOURCES", str(tmp_path))
    monkeypatch.delenv("RATFLEA_VEX_DIR", raising=False)
    store = lambda keys, cves: []                                      # noqa: E731 - stand-in tenant store
    lookup, vex_docs = advisory_sources.for_backend(store)
    assert callable(lookup)
    assert [v["cve"] for _, v in advisories.evaluate(_demolib(), lookup, [])] == ["CVE-2026-00001"]


def test_sbom_analysis_uses_advisory_lookup(tmp_path):
    from ratflea_engine import sbom_analysis
    _write(tmp_path / "osv1.json", OSV_DOC)
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    cdx = {"bomFormat": "CycloneDX", "specVersion": "1.5",
           "components": [{"type": "library", "name": "demolib", "version": "1.0.0", "purl": "pkg:pypi/demolib@1.0.0"}]}
    rec = sbom_analysis.analyse("proj", [("sbom.json", json.dumps(cdx).encode())], None, advisory_lookup=lookup)
    assert any(v.get("cve") == "CVE-2026-00001" for v in rec.get("vulnerabilities") or [])


def test_newly_supported_ecosystem_matches(tmp_path):
    # CRAN (R) is one of the ecosystems added to the native matching map; it must match end to end.
    cran_doc = {
        "id": "OSV-TEST-CRAN", "modified": "2026-01-01T00:00:00Z", "summary": "Flaw in an R package",
        "aliases": ["CVE-2026-09999"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}],
        "affected": [{"package": {"ecosystem": "CRAN", "name": "somepkg"},
                      "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
    }
    _write(tmp_path / "cran.json", cran_doc)
    lookup, _ = advisory_sources.build_lookup({"sources": [{"type": "file", "path": str(tmp_path)}]})
    comps = [{"ecosystem": "cran", "name": "somepkg", "version": "1.0.0", "file": "DESCRIPTION",
              "purl": "pkg:cran/somepkg@1.0.0"}]
    pairs = advisories.evaluate(comps, lookup, [])
    assert [v["cve"] for _, v in pairs] == ["CVE-2026-09999"]


def test_corroboration_raises_confidence():
    # Two independent advisory databases agreeing is an honest, modest confidence signal.
    base = {"engine": "sca", "rule_id": "CVE-2026-00001", "file": "requirements.txt", "reachable": True,
            "advisory_sources": ["OSV"]}
    one = verify.assess(dict(base))
    two = verify.assess({**base, "advisory_sources": ["OSV", "NVD"]})
    assert two["confidence"] >= one["confidence"]
    assert any("more than one independent advisory database" in c["check"] for c in two["checks"])
