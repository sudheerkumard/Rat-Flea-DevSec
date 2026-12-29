# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Full CycloneDX component-type coverage: every component kind the standard defines is recognised and
counted, cryptographic-asset components (CBOM) are analysed for weak/broken/quantum-vulnerable crypto, and
the SBOM the engine produces is a current (1.6, ECMA-424) bill of materials."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ratflea_engine import sbom, sbom_analysis  # noqa: E402


@pytest.fixture(autouse=True)
def offline(monkeypatch, tmp_path):
    monkeypatch.setenv("RATFLEA_OFFLINE", "1")
    monkeypatch.setenv("RATFLEA_LEARNED_FILE", str(tmp_path / "learned.json"))


# One component of every CycloneDX component type, plus cryptographic assets to analyse.
ALL_TYPES = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
    {"type": "application", "name": "checkout-api", "version": "2.1.0"},
    {"type": "framework", "name": "spring-boot", "version": "3.2.0", "purl": "pkg:maven/org.springframework.boot/spring-boot@3.2.0"},
    {"type": "library", "name": "requests", "version": "2.19.0", "purl": "pkg:pypi/requests@2.19.0"},
    {"type": "container", "name": "nginx", "version": "1.25", "purl": "pkg:docker/nginx@1.25"},
    {"type": "operating-system", "name": "debian", "version": "12"},
    {"type": "device", "name": "plc-controller", "version": "4"},
    {"type": "device-driver", "name": "can-bus-driver", "version": "1.2"},
    {"type": "firmware", "name": "gateway-fw", "version": "0.9"},
    {"type": "file", "name": "config.yaml", "version": ""},
    {"type": "machine-learning-model", "name": "fraud-scorer", "version": "3", "purl": "pkg:huggingface/acme/fraud-scorer@3"},
    {"type": "data", "name": "training-set", "version": "2024"},
    {"type": "platform", "name": "edge-runtime", "version": "1"},
    # Cryptographic assets (CBOM)
    {"type": "cryptographic-asset", "name": "MD5", "cryptoProperties": {"assetType": "algorithm",
        "algorithmProperties": {"primitive": "hash"}}},
    {"type": "cryptographic-asset", "name": "RSA-1024", "cryptoProperties": {"assetType": "algorithm",
        "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": "1024"}}},
    {"type": "cryptographic-asset", "name": "TLSv1.0", "cryptoProperties": {"assetType": "protocol",
        "protocolProperties": {"type": "tls", "version": "1.0"}}},
    {"type": "cryptographic-asset", "name": "RSA-3072", "cryptoProperties": {"assetType": "algorithm",
        "algorithmProperties": {"primitive": "pke", "parameterSetIdentifier": "3072"}}},
    {"type": "cryptographic-asset", "name": "AES-256-GCM", "cryptoProperties": {"assetType": "algorithm",
        "algorithmProperties": {"primitive": "ae"}}},
    {"type": "cryptographic-asset", "name": "ML-KEM-768", "cryptoProperties": {"assetType": "algorithm",
        "algorithmProperties": {"primitive": "kem"}}},
]}


def _analyse(doc=ALL_TYPES):
    return sbom_analysis.analyse("cdx", [("cdx.json", json.dumps(doc).encode())])


def test_every_cyclonedx_component_type_is_counted():
    rec = _analyse()
    bd = rec["summary"]["component_types"]
    for t in ("application", "framework", "library", "container", "operating-system", "device",
              "device-driver", "firmware", "file", "machine-learning-model", "data", "platform",
              "cryptographic-asset"):
        assert bd.get(t, 0) >= 1, f"component type {t} not recognised in the breakdown"
    assert rec["summary"]["ml_models"] == 1
    assert rec["summary"]["cryptographic_assets"] == 6


def test_cbom_flags_broken_weak_and_quantum_vulnerable_crypto():
    rec = _analyse()
    cbom = [v for v in rec["vulnerabilities"] if v.get("engine") == "cbom"]
    titles = " || ".join(v["title"] for v in cbom)
    # broken / under-strength: MD5, RSA-1024, TLS 1.0  -> high, CWE-327
    assert "MD5" in titles and "RSA-1024" in titles and "1024-bit" in titles
    assert any("TLS" in v["title"] for v in cbom)
    assert all(v["cwe"] == "CWE-327" for v in cbom)
    broken = [v for v in cbom if v["rule_id"] == "RF-CBOM-001"]
    assert broken and all(v["severity"] == "high" for v in broken)
    # quantum-vulnerable migration item: RSA-3072 (strong today, PQC later) -> low, not "broken"
    pqc = [v for v in cbom if v["rule_id"] == "RF-CBOM-002"]
    assert any("RSA-3072" in v["title"] for v in pqc) and all(v["severity"] == "low" for v in pqc)
    # no false positives on sound modern crypto
    assert not any("AES-256" in v["title"] or "ML-KEM" in v["title"] for v in cbom)


def test_produced_sbom_is_current_standard_and_preserves_component_types():
    doc = sbom.cyclonedx([
        {"name": "requests", "version": "2.19.0", "purl": "pkg:pypi/requests@2.19.0", "ecosystem": "pypi"},
        {"name": "debian", "version": "12", "purl": "pkg:generic/debian@12", "ecosystem": "cpe",
         "component_type": "operating-system"},
    ], "svc")
    assert doc["specVersion"] == "1.6" and doc["bomFormat"] == "CycloneDX"
    types = {c["name"]: c["type"] for c in doc["components"]}
    assert types["requests"] == "library" and types["debian"] == "operating-system"
