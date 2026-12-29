# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""The offline advisory pack must feed every ecosystem the SBOM scanner can match, so a component is never
scanned with no advisory data behind it. The OSV dumps aggregate the upstream feeds (RubySec, Go vuln DB,
FriendsOfPHP/Packagist, PyPA, RustSec, ...) per ecosystem."""
import importlib.util
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ratflea_engine import vulndb  # noqa: E402

_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "fetch_osv_dumps.py")
_spec = importlib.util.spec_from_file_location("fetch_osv_dumps", _PATH)
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)


def test_osv_dumps_cover_every_scanner_ecosystem():
    scanner = set(vulndb.OSV_ECO.values())          # OSV ecosystem names the scanner matches against
    dumps = set(_mod.ECOSYSTEMS)                     # ecosystems the offline pack pulls
    missing = scanner - dumps
    assert not missing, f"scanner ecosystems with no advisory feed: {sorted(missing)}"
