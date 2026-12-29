# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Pluggable advisory sources: read whatever vulnerability data a customer already runs.

The native dependency-intelligence engine (``vulndb``) queries the public OSV service by
default. This module lets an operator point the engine at their *own* advisory data instead
of, or in addition to, that service — a directory of advisory documents, an NVD or OSV mirror
on disk, or an internal REST endpoint — without the Enterprise backend. Every source is parsed
into the one normalized advisory schema (see ``advisories.normalize``) and exposed as an
``advisory_lookup`` callable that ``sbom.match_advisories`` consumes, so a customer's data flows
through the exact same conservative, version-range matcher as every other source.

Disposition documents (OpenVEX / CycloneDX VEX / CSAF VEX) are routed to a separate VEX feed and
applied with ``vex.apply`` after matching, so a customer's "not affected" decisions suppress or
down-rank findings rather than create them.

Configuration (all optional; with none set the engine behaves exactly as before):

  RATFLEA_ADVISORY_SOURCES   a path to a JSON config file, inline JSON, or a single directory.
                            JSON shape: {"sources": [ {...}, ... ], "vex": [ {...}, ... ]}
  RATFLEA_ADVISORY_DIR       shorthand: a directory of advisory documents (auto-detected)
  RATFLEA_VEX_DIR            shorthand: a directory of VEX / disposition documents
  RATFLEA_ADVISORY_REST      shorthand: a REST endpoint returning advisory documents

A source entry is {"type": "file"|"osv"|"nvd"|"ghsa"|"csaf"|"rest", "path"|"url": ..., ...}.
``file`` auto-detects each document's format and auto-routes VEX documents to the VEX feed, so
"point us at this folder" is a single line. Parsing never raises: a malformed document is
skipped and counted, and the scan report lists which sources were read.
"""
from __future__ import annotations

import glob
import gzip
import json
import os

from . import advisories, vulndb

# Formats that advisories.normalize() understands, by the source label it expects.
_ADVISORY_FORMATS = {"osv": "OSV", "ghsa": "GITHUB", "github": "GITHUB", "nvd": "NVD", "csaf": "REDHAT", "redhat": "REDHAT"}


def _status_error(msg: str) -> None:
    try:
        vulndb.scan_status()["errors"].add(msg)
    except Exception:
        pass


def _status_source(msg: str) -> None:
    try:
        vulndb.scan_status()["sources"].add(msg)
    except Exception:
        pass


def _read_json_docs(path: str):
    """Yield parsed JSON documents under ``path`` (a file or a directory, .json/.json.gz).

    A list document yields each element; an NVD-feed wrapper ({"vulnerabilities":[{"cve":..}]}
    or {"CVE_Items":[{"cve":..}]}) yields each inner CVE object.
    """
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "**", "*.json"), recursive=True) +
                       glob.glob(os.path.join(path, "**", "*.json.gz"), recursive=True))
    elif os.path.exists(path):
        files = [path]
    else:
        _status_error(f"advisory source path not found: {path}")
        return
    for fp in files:
        try:
            raw = gzip.open(fp, "rt", encoding="utf-8").read() if fp.endswith(".gz") else open(fp, encoding="utf-8").read()
            doc = json.loads(raw)
        except Exception as exc:
            _status_error(f"advisory document unreadable ({os.path.basename(fp)}): {type(exc).__name__}")
            continue
        yield from _unwrap(doc)


def _unwrap(doc):
    if isinstance(doc, list):
        for item in doc:
            yield from _unwrap(item)
        return
    if isinstance(doc, dict):
        # NVD feed wrappers hold the advisory under each element's "cve" key.
        if isinstance(doc.get("vulnerabilities"), list) and all(isinstance(v, dict) and "cve" in v for v in doc["vulnerabilities"]) and doc["vulnerabilities"]:
            for v in doc["vulnerabilities"]:
                yield v["cve"]
            return
        if isinstance(doc.get("CVE_Items"), list):
            for v in doc["CVE_Items"]:
                yield v.get("cve", v)
            return
    yield doc


def _is_vex(doc) -> bool:
    """A disposition document (suppresses/labels findings) rather than an advisory (creates them)."""
    if not isinstance(doc, dict):
        return False
    ctx = str(doc.get("@context") or "")
    if "openvex" in ctx:
        return True
    # CycloneDX VEX: vulnerabilities carry an analysis/state disposition.
    if doc.get("bomFormat") == "CycloneDX" and any(isinstance(v, dict) and v.get("analysis") for v in doc.get("vulnerabilities") or []):
        return True
    # CSAF VEX profile (distinct from a CSAF security advisory).
    if ((doc.get("document") or {}).get("category") or "").lower().endswith("vex"):
        return True
    return False


def _detect_source(doc) -> str | None:
    """The advisories.normalize() source label for an advisory document, or None if unrecognized."""
    if not isinstance(doc, dict):
        return None
    if doc.get("ghsa_id"):
        return "GITHUB"
    if isinstance(doc.get("document"), dict) and doc.get("vulnerabilities") is not None:
        return "REDHAT"  # CSAF security advisory (normalize validates the publisher)
    ident = str(doc.get("id") or "")
    if doc.get("vulnStatus") or doc.get("metrics") or (ident.startswith("CVE-") and doc.get("descriptions")):
        return "NVD"
    if doc.get("affected") is not None and doc.get("id"):
        return "OSV"
    return None


def _normalize_doc(doc, forced: str | None):
    """Return a normalized advisory record, or None if the document is not a usable advisory."""
    source = forced or _detect_source(doc)
    if not source:
        return None
    try:
        return advisories.normalize(source, doc)
    except Exception as exc:
        # A non-Red Hat CSAF advisory is the common "unsupported" case; skip it, don't fail the scan.
        _status_error(f"advisory document skipped ({source}): {type(exc).__name__}")
        return None


def _load_file_source(path: str, fmt: str | None, records: list, vex_docs: list) -> None:
    forced = _ADVISORY_FORMATS.get((fmt or "").lower()) if fmt and fmt != "auto" else None
    n = 0
    for doc in _read_json_docs(path):
        if forced is None and _is_vex(doc):
            vex_docs.append(doc)
            continue
        rec = _normalize_doc(doc, forced)
        if rec is not None:
            records.append(rec)
            n += 1
    if n:
        _status_source(f"advisory source: {os.path.basename(path.rstrip('/')) or path} ({n})")


def _load_rest_source(url: str, mode: str, fmt: str | None, records: list) -> None:
    """Fetch advisory documents from an operator-configured HTTP endpoint.

    mode "list" (default): GET returns a list of advisory documents, or {"advisories":[...]}.
    The endpoint URL is operator-configured, so it is treated like the OSV/mirror URLs vulndb uses.
    """
    if vulndb.offline():
        _status_error(f"advisory REST source skipped (offline): {url}")
        return
    try:
        payload = vulndb._http_json(url)  # operator-set endpoint; same trust model as RATFLEA_OSV_URL
    except Exception as exc:
        _status_error(f"advisory REST source unreachable: {type(exc).__name__}")
        return
    docs = payload.get("advisories") if isinstance(payload, dict) else payload
    if not isinstance(docs, list):
        _status_error("advisory REST source returned no advisory list")
        return
    forced = _ADVISORY_FORMATS.get((fmt or "").lower()) if fmt and fmt != "auto" else None
    n = 0
    for doc in docs:
        rec = _normalize_doc(doc, forced)
        if rec is not None:
            records.append(rec)
            n += 1
    _status_source(f"advisory source: REST {url} ({n})")


def _config_from_env() -> dict | None:
    raw = os.environ.get("RATFLEA_ADVISORY_SOURCES", "").strip()
    cfg: dict = {"sources": [], "vex": []}
    if raw:
        if raw[:1] in "{[":
            try:
                parsed = json.loads(raw)
            except Exception as exc:
                _status_error(f"RATFLEA_ADVISORY_SOURCES is not valid JSON: {type(exc).__name__}")
                parsed = None
        elif os.path.isdir(raw):
            parsed = {"sources": [{"type": "file", "path": raw}]}
        elif os.path.exists(raw):
            try:
                parsed = json.loads(open(raw, encoding="utf-8").read())
            except Exception as exc:
                _status_error(f"advisory source config unreadable: {type(exc).__name__}")
                parsed = None
        else:
            _status_error(f"RATFLEA_ADVISORY_SOURCES path not found: {raw}")
            parsed = None
        if isinstance(parsed, list):
            cfg["sources"].extend(parsed)
        elif isinstance(parsed, dict):
            cfg["sources"].extend(parsed.get("sources") or [])
            cfg["vex"].extend(parsed.get("vex") or [])
    if os.environ.get("RATFLEA_ADVISORY_DIR"):
        cfg["sources"].append({"type": "file", "path": os.environ["RATFLEA_ADVISORY_DIR"]})
    if os.environ.get("RATFLEA_ADVISORY_REST"):
        cfg["sources"].append({"type": "rest", "url": os.environ["RATFLEA_ADVISORY_REST"]})
    if os.environ.get("RATFLEA_VEX_DIR"):
        cfg["vex"].append({"type": "file", "path": os.environ["RATFLEA_VEX_DIR"]})
    return cfg if (cfg["sources"] or cfg["vex"]) else None


def load(config: dict) -> tuple[list, list]:
    """Parse every configured source into (advisory records, raw VEX documents)."""
    records: list = []
    vex_docs: list = []
    for src in config.get("sources") or []:
        if not isinstance(src, dict):
            continue
        kind = str(src.get("type") or "file").lower()
        if kind == "rest":
            if src.get("url"):
                _load_rest_source(src["url"], str(src.get("mode") or "list"), src.get("format"), records)
            continue
        path = src.get("path")
        if not path:
            _status_error(f"advisory source missing path: {kind}")
            continue
        fmt = src.get("format") or ({"osv": "osv", "nvd": "nvd", "ghsa": "ghsa", "csaf": "csaf"}.get(kind))
        _load_file_source(path, fmt, records, vex_docs)
    for src in config.get("vex") or []:
        if isinstance(src, dict) and src.get("path"):
            for doc in _read_json_docs(src["path"]):
                vex_docs.append(doc)
    return records, vex_docs


def _index(records: list) -> tuple[dict, dict]:
    """Index normalized records by package key (for matching) and by CVE (for NVD/CSAF enrichment)."""
    by_key: dict = {}
    by_cve: dict = {}
    for rec in records:
        data = (rec.get("payload") or {}).get("normalized") or {}
        if data.get("schema") != 1:
            continue
        for key in {r["key"] for r in data.get("rules") or [] if r.get("key")}:
            by_key.setdefault(key, []).append(rec)
        for cve in rec.get("payload", {}).get("cve_ids") or []:
            by_cve.setdefault(cve, []).append(rec)
    return by_key, by_cve


def build_lookup(config: dict):
    """Return an ``advisory_lookup(keys, cves)`` callable plus the loaded VEX documents.

    The callable has the exact contract ``advisories.evaluate`` expects: given the component
    keys and live CVE ids of a scan, it returns the matching normalized records. Sources are
    read once here; a blank config yields ``(None, [])`` so the engine is unchanged.
    """
    records, vex_docs = load(config)
    if not records and not vex_docs:
        return None, []
    by_key, by_cve = _index(records)

    def lookup(keys, cves):
        want_keys = set(keys or [])
        want_cves = set(cves or [])
        seen = set()
        out = []
        for key in want_keys:
            for rec in by_key.get(key, []):
                rid = id(rec)
                if rid not in seen:
                    seen.add(rid)
                    out.append(rec)
        for cve in want_cves:
            for rec in by_cve.get(cve, []):
                rid = id(rec)
                if rid not in seen:
                    seen.add(rid)
                    out.append(rec)
        return out

    return (lookup if records else None), vex_docs


def from_env():
    """Build (advisory_lookup, vex_documents) from the environment, or (None, []) if unconfigured."""
    config = _config_from_env()
    if not config:
        return None, []
    return build_lookup(config)


def combine(*lookups):
    """Merge several ``advisory_lookup`` callables into one (e.g. a tenant store + env sources).

    Returns None if none are callable, the single one if only one is, otherwise a callable that
    queries each and concatenates their records. The downstream matcher de-duplicates overlapping
    advisories, so the same CVE reported by two sources collapses to one finding.
    """
    live = [lk for lk in lookups if callable(lk)]
    if not live:
        return None
    if len(live) == 1:
        return live[0]

    def lookup(keys, cves):
        out = []
        for lk in live:
            try:
                out.extend(lk(keys, cves) or [])
            except Exception as exc:
                _status_error(f"advisory lookup failed: {type(exc).__name__}")
        return out

    return lookup


def for_backend(store_lookup=None):
    """Combine a backend tenant-store lookup with any operator-configured env sources.

    Returns (advisory_lookup, vex_documents) for the server-side scan and SBOM-analysis paths, so
    a self-hosted deployment reads both its own advisory store and whatever sources the operator
    configured via RATFLEA_ADVISORY_SOURCES. Either part may be empty.
    """
    env_lookup, vex_docs = from_env()
    return combine(store_lookup, env_lookup), vex_docs
