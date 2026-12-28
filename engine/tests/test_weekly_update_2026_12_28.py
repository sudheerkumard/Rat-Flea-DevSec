# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Rules added in the 2026-12-28 engine update: secrets encoded so that log masking misses them, secrets reachable from
a push to any branch, MCP routes registered without the middleware their sibling route has, and December 2026
malicious npm releases. Every rule has a positive and a negative case."""
import os
import shutil
import subprocess

import pytest

from myelin_engine import cicd_posture, supply_chain

HERE = os.path.dirname(__file__)
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
RULES = os.path.join(ROOT, "engine", "myelin_engine", "rules", "sast")


def _write(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)


def _ids(fs, rid):
    return [f for f in fs if f["rule_id"] == rid]


# ------------------------------------------------------------------------------------------ NM-CICD-023
ENCODED = """on:
  push:
    branches: [main]
permissions: {}
jobs:
  probe:
    runs-on: ubuntu-latest
    env:
      SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}
    steps:
      - run: echo "${{ secrets.DEPLOY_TOKEN }}" | base64 -w0
      - run: printf '%s' "$SIGNING_KEY" | xxd -p >> "$GITHUB_STEP_SUMMARY"
      - env:
          REG: ${{ secrets.REGISTRY_PASSWORD }}
        run: |
          mkdir -p out
          echo "$REG" | rev > out/r.txt
"""


def test_cicd_023_secret_encoded_before_it_is_printed(tmp_path):
    _write(str(tmp_path), ".github/workflows/probe.yml", ENCODED)
    f = _ids(cicd_posture.scan_path(str(tmp_path), "r"), "NM-CICD-023")
    assert sorted(x["line"] for x in f) == [11, 12, 17], f
    assert all(x["severity"] == "high" and x["owasp_cicd"] == "CICD-SEC-6" for x in f)


SAFE_ENCODING = """on:
  push:
    branches: [main]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ secrets.KEYSTORE_B64 }}" | base64 -d > release.jks
      - run: echo "${{ secrets.KEYSTORE_B64 }}" | base64 --decode > release.jks
      - run: |
          AUTH=$(printf '%s:%s' "$USER" "${{ secrets.API_PASSWORD }}" | base64)
          curl -H "Authorization: Basic $AUTH" https://example.invalid/upload
      - run: echo "${{ github.sha }}" | base64
      # - run: echo "${{ secrets.OLD }}" | base64
"""


def test_cicd_023_not_reported_for_decoding_captured_values_or_non_secrets(tmp_path):
    _write(str(tmp_path), ".github/workflows/build.yml", SAFE_ENCODING)
    assert not _ids(cicd_posture.scan_path(str(tmp_path), "r"), "NM-CICD-023")


# ------------------------------------------------------------------------------------------ NM-CICD-024
@pytest.mark.parametrize("trigger", ["on: push", "on: [push, pull_request]", "on:\n  push:\n    branches: ['**']",
                                     "on:\n  push:\n    paths: ['src/**']"])
def test_cicd_024_secrets_on_any_branch_push(tmp_path, trigger):
    _write(str(tmp_path), ".github/workflows/ci.yml", trigger + "\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                                                      "    steps:\n      - run: ./publish.sh\n        env:\n"
                                                      "          TOKEN: ${{ secrets.PUBLISH_TOKEN }}\n")
    f = _ids(cicd_posture.scan_path(str(tmp_path), "r"), "NM-CICD-024")
    assert len(f) == 1 and f[0]["severity"] == "medium" and "PUBLISH_TOKEN" in f[0]["evidence"], f


@pytest.mark.parametrize("trigger,job_extra", [
    ("on:\n  push:\n    branches: [main, 'release/*']", ""),
    ("on:\n  push:\n    tags: ['v*']", ""),
    ("on:\n  push:\n    branches-ignore: ['dependabot/**']", ""),
    ("on: push", "    environment: production\n"),
    ("on: push", "    if: github.ref == 'refs/heads/main'\n"),
    ("on: pull_request", ""),
])
def test_cicd_024_not_reported_for_filtered_or_guarded_pushes(tmp_path, trigger, job_extra):
    _write(str(tmp_path), ".github/workflows/ci.yml", trigger + "\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                                                      + job_extra + "    steps:\n      - run: ./publish.sh\n        env:\n"
                                                      "          TOKEN: ${{ secrets.PUBLISH_TOKEN }}\n")
    assert not _ids(cicd_posture.scan_path(str(tmp_path), "r"), "NM-CICD-024")


def test_cicd_024_ignores_the_job_token(tmp_path):
    _write(str(tmp_path), ".github/workflows/ci.yml", "on: push\npermissions: {}\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                                                      "    steps:\n      - run: gh release list\n        env:\n"
                                                      "          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}\n")
    assert not _ids(cicd_posture.scan_path(str(tmp_path), "r"), "NM-CICD-024")


# ------------------------------------------------------------------------------------------ MCP route rules (Opengrep)
@pytest.mark.skipif(not shutil.which("opengrep"), reason="opengrep not installed")
@pytest.mark.parametrize("lang,ext", [("go", "go"), ("javascript", "js")])
def test_mcp_route_rules_pass_their_fixtures(lang, ext):
    cfg = os.path.join(RULES, f"{lang}_mcp.yaml")
    fixture = os.path.join(HERE, "sast_rules", f"{lang}_mcp.{ext}")
    cp = subprocess.run(["opengrep", "scan", "--test", "--config", cfg, fixture], capture_output=True, text=True, timeout=300)
    assert "All tests passed" in cp.stdout + cp.stderr, cp.stdout[-1500:] + cp.stderr[-1500:]


def test_mcp_route_rules_are_original_and_have_both_kinds_of_sample():
    for lang, ext in (("go", "go"), ("javascript", "js")):
        rule = open(os.path.join(RULES, f"{lang}_mcp.yaml"), encoding="utf-8").read()
        assert "Original work: not derived from the semgrep-rules registry." in rule.replace("\n# ", " ")
        fixture = open(os.path.join(HERE, "sast_rules", f"{lang}_mcp.{ext}"), encoding="utf-8").read()
        assert "// ruleid:" in fixture and "// ok:" in fixture


# ------------------------------------------------------------------------------------------ NM-SUP-001 / NM-SUP-010
def test_indicator_pack_covers_december_2026_npm_releases(tmp_path):
    comps = [{"ecosystem": "npm", "name": n, "version": v, "file": "package-lock.json"}
             for n, v in (("raster-svg", "1.0.0"), ("raster-decode", "1.0.2"), ("epismo", "1.42.0"), ("epismo", "1.41.0"),
                          ("@expofp/floorplan", "3.73.0"), ("@expofp/floorplan", "3.72.0"), ("svg-raster", "1.0.0"))]
    mal = [f for f in supply_chain.scan("/nonexistent", "r", comps, online=False) if f["rule_id"] == "NM-SUP-001"]
    assert sorted((f["package"], f["version"]) for f in mal) == [("@expofp/floorplan", "3.73.0"), ("epismo", "1.42.0"),
                                                                 ("raster-decode", "1.0.2"), ("raster-svg", "1.0.0")]
    root = str(tmp_path)
    _write(root, "lib/k.js", "const KEY = 'https://" + "breaking" + "xz.lat/k';\n")
    _write(root, "lib/ok.js", "const SITE = 'https://artxz.example/';\n")
    hits = [f["file"] for f in supply_chain.scan(root, "r", [], online=False) if f["rule_id"] == "NM-SUP-010"]
    assert hits == [os.path.join("lib", "k.js")], hits
