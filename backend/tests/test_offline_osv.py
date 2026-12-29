# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Air-gapped scans match components against OSV ecosystem exports on disk."""
import hashlib
import io
import datetime
import json
import os
import sys
import time
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "engine"))
from ratflea_engine import orchestrator, sbom, vulndb  # noqa: E402

DOCS = [
    {"id": "GHSA-test-pyyaml", "aliases": ["CVE-2020-14343"], "summary": "Arbitrary code execution in full_load",
     "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-20"]},
     "affected": [{"package": {"ecosystem": "PyPI", "name": "PyYAML"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}]}]},
    {"id": "GHSA-test-lodash", "aliases": ["CVE-2021-23337"], "summary": "Command injection in template",
     "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}]}]},
    {"id": "MAL-2026-0001", "summary": "Malicious code in evil-pkg",
     "affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"}, "versions": ["1.0.0"]}]},
    {"id": "GHSA-test-last", "summary": "last_affected range",
     "affected": [{"package": {"ecosystem": "npm", "name": "semver"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "7.0.0"}, {"last_affected": "7.5.1"}]}]}]},
]


def _export(tmp_path):
    d = tmp_path / "osv"
    d.mkdir()
    archives = []
    for ecosystem, docs in (("PyPI", [DOCS[0]]), ("npm", DOCS[1:])):
        archive = d / (ecosystem + ".zip")
        with zipfile.ZipFile(archive, "w") as z:
            for doc in docs:
                z.writestr(doc["id"] + ".json", json.dumps(doc))
        archives.append({"ecosystem": ecosystem, "file": archive.name,
                         "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                         "size_bytes": archive.stat().st_size})
    manifest = {"schema_version": 1, "source": "OSV ecosystem exports",
                "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "archives": archives}
    (d / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return str(d)


def test_version_ranges():
    assert vulndb.affected(DOCS[0], "pypi", "pyyaml", "5.3.1") and not vulndb.affected(DOCS[0], "pypi", "pyyaml", "5.4")
    assert vulndb.affected(DOCS[1], "npm", "lodash", "4.17.15") and not vulndb.affected(DOCS[1], "npm", "lodash", "3.10.1")
    assert vulndb.affected(DOCS[3], "npm", "semver", "7.5.1") and not vulndb.affected(DOCS[3], "npm", "semver", "7.5.2")


def test_offline_scan_uses_exports(tmp_path, monkeypatch):
    monkeypatch.setenv("RATFLEA_OFFLINE", "1")
    monkeypatch.setenv("RATFLEA_OSV_EXPORT_DIR", _export(tmp_path))
    comps = [{"ecosystem": "pypi", "name": "pyyaml", "version": "5.3.1", "file": "requirements.txt", "purl": "pkg:pypi/pyyaml@5.3.1", "license": "MIT", "via": None},
             {"ecosystem": "npm", "name": "lodash", "version": "4.17.15", "file": "package.json", "purl": "pkg:npm/lodash@4.17.15", "license": "MIT", "via": None},
             {"ecosystem": "npm", "name": "evil-pkg", "version": "1.0.0", "file": "package.json", "purl": "pkg:npm/evil-pkg@1.0.0", "license": "unknown", "via": None}]
    fs = sbom.match_advisories(comps)
    ids = {(f["engine"], f["rule_id"]) for f in fs}
    assert ("sca", "CVE-2020-14343") in ids and ("sca", "CVE-2021-23337") in ids and ("supply", "RF-SUP-001") in ids
    y = next(f for f in fs if f["rule_id"] == "CVE-2020-14343")
    assert y["fixed_version"] == "5.4" and y["severity"] == "critical"
    res = orchestrator.scan(os.path.join(ROOT, "demo", "vulnerable-app"), "x", use_external=False)
    assert "OSV offline export" in res["intelligence"]["sources"]



def test_offline_export_rejects_modified_archive(tmp_path, monkeypatch):
    export_dir = _export(tmp_path)
    archive = os.path.join(export_dir, "npm.zip")
    with open(archive, "ab") as fh:
        fh.write(b"tampered")
    monkeypatch.setenv("RATFLEA_OFFLINE", "1")
    monkeypatch.setenv("RATFLEA_OSV_EXPORT_DIR", export_dir)
    vulndb._EXPORT.update(signature=None, index=None)
    assert vulndb._export_index() is None
    assert any("checksum mismatch" in error for error in vulndb.STATUS["errors"])


def test_offline_export_cache_invalidates_when_archive_changes(tmp_path, monkeypatch):
    export_dir = _export(tmp_path)
    monkeypatch.setenv("RATFLEA_OSV_EXPORT_DIR", export_dir)
    vulndb._EXPORT.update(signature=None, index=None)
    first = vulndb._export_index()
    assert first and ("npm", "lodash") in first
    archive = os.path.join(export_dir, "npm.zip")
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("empty.json", json.dumps({"id": "GHSA-empty", "affected": []}))
    manifest_path = os.path.join(export_dir, "manifest.json")
    manifest = json.loads(open(manifest_path, encoding="utf-8").read())
    npm = next(entry for entry in manifest["archives"] if entry["ecosystem"] == "npm")
    npm["sha256"] = hashlib.sha256(open(archive, "rb").read()).hexdigest()
    npm["size_bytes"] = os.path.getsize(archive)
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    second = vulndb._export_index()
    assert set(second) == {("pypi", "pyyaml")}



def test_offline_export_age_uses_utc_and_rejects_future_dates(tmp_path, monkeypatch):
    export_dir = _export(tmp_path)
    monkeypatch.setenv("RATFLEA_OSV_EXPORT_DIR", export_dir)
    monkeypatch.setenv("RATFLEA_OSV_MAX_AGE_DAYS", "1")
    manifest_path = os.path.join(export_dir, "manifest.json")
    manifest = json.loads(open(manifest_path, encoding="utf-8").read())
    old = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=2)
    manifest["generated_at"] = old.strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    vulndb._EXPORT.update(signature=None, index=None)
    assert vulndb._export_index() is None
    assert any("stale" in error for error in vulndb.STATUS["errors"])


def test_offline_export_rejects_future_generated_at(tmp_path, monkeypatch):
    export_dir = _export(tmp_path)
    monkeypatch.setenv("RATFLEA_OSV_EXPORT_DIR", export_dir)
    manifest_path = os.path.join(export_dir, "manifest.json")
    manifest = json.loads(open(manifest_path, encoding="utf-8").read())
    future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    manifest["generated_at"] = future.strftime("%Y-%m-%dT%H:%M:%SZ")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    vulndb._EXPORT.update(signature=None, index=None)
    assert vulndb._export_index() is None
    assert any("in the future" in error for error in vulndb.STATUS["errors"])


def test_offline_export_rejects_invalid_max_age_policy(tmp_path, monkeypatch):
    export_dir = _export(tmp_path)
    monkeypatch.setenv("RATFLEA_OSV_EXPORT_DIR", export_dir)
    monkeypatch.setenv("RATFLEA_OSV_MAX_AGE_DAYS", "-1")
    vulndb._EXPORT.update(signature=None, index=None)
    assert vulndb._export_index() is None
    assert any("non-negative number" in error for error in vulndb.STATUS["errors"])


def test_download_exports_writes_valid_json_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(vulndb.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(b"test archive"))
    vulndb.download_exports(str(tmp_path), ecosystems=("npm",))
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["archives"][0]["ecosystem"] == "npm"
    assert manifest["archives"][0]["sha256"] == hashlib.sha256(b"test archive").hexdigest()


def test_slim_osv_keeps_matching_fields_and_drops_bulk():
    doc = {
        "id": "GHSA-slim-test", "aliases": ["CVE-2026-0001"], "related": ["CVE-2026-0002"],
        "summary": "Prototype pollution in merge()",
        "details": "The `merge()` function is vulnerable. " + "padding tail. " * 400,
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "database_specific": {"severity": "CRITICAL", "cwe_ids": ["CWE-1321"]},
        "references": [{"type": "WEB", "url": f"https://e/{i}"} for i in range(25)],
        "credits": [{"name": "r", "type": "FINDER"}], "schema_version": "1.6.0",
        "affected": [{"package": {"ecosystem": "npm", "name": "example-lib"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
                      "versions": ["4.17.15"], "ecosystem_specific": {"affected_functions": ["merge"]},
                      "database_specific": {"x": 1}, "severity": "CRITICAL"}],
    }
    slim = vulndb._slim_osv(doc)
    # bulk dropped
    assert "references" not in slim and "credits" not in slim and "schema_version" not in slim
    assert "severity" not in slim["affected"][0]                 # unused per-affected subfield dropped
    assert len(slim["details"]) <= vulndb._OSV_DETAILS_CAP < len(doc["details"])
    # matching and output fields preserved
    assert vulndb.affected(slim, "npm", "example-lib", "4.17.15")
    assert not vulndb.affected(slim, "npm", "example-lib", "4.17.21")
    assert vulndb._severity_of(slim) == vulndb._severity_of(doc)
    assert vulndb._fixed_for(slim, "npm", "example-lib") == vulndb._fixed_for(doc, "npm", "example-lib")
    assert vulndb._summary(slim) == vulndb._summary(doc)         # summary line survives the details cap
    from ratflea_engine import reachability
    assert "merge" in reachability.symbols(slim, "npm", "example-lib")["structured"]
